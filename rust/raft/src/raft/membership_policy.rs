//! Construction and ingress policy for a fixed local consensus group.

#[cfg(feature = "consensus")]
use {
    super::{Command, RaftConfig, RaftError, RaftStorage, Result, StateMachine},
    protobuf::Message,
    raft::{
        eraftpb::{ConfChange, ConfChangeType, ConfState, Entry, EntryType},
        Storage,
    },
};

/// The membership authority selected by the owning runtime at construction.
/// Storage requirements remain inspectable independently of the consensus driver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MembershipPolicy {
    #[default]
    Managed,
    FixedLocal,
}

/// Reader capabilities admitted on this replica for the current operation.
#[derive(Clone, Copy, Debug, Default)]
pub struct StorageReaders {
    pub replica_control: bool,
    pub files: bool,
    pub mount_references: bool,
    pub parent_mounts: bool,
    pub mount_receipts: bool,
    pub mount_declarations: bool,
    pub mount_withdrawals: bool,
    pub mount_unlink: bool,
    pub mount_replacement: bool,
    pub metadata_presence: bool,
    pub stream_delivery: bool,
    pub private_mounts: bool,
    pub original_mount_target: bool,
    pub original_mount_adoption: bool,
    pub original_mount_reconciliation: bool,
    pub founding_mount_grants: bool,
}

impl StorageReaders {
    pub(super) fn supports(self, reader: super::MemberReader) -> bool {
        use super::MemberReader;
        match reader {
            MemberReader::FoundingMountGrants => self.founding_mount_grants,
            MemberReader::Files => self.files,
            MemberReader::MountReferences => self.mount_references,
            MemberReader::ParentMounts => self.parent_mounts,
            MemberReader::MountReceipts => self.mount_receipts,
            MemberReader::MountDeclarations => self.mount_declarations,
            MemberReader::MountWithdrawals => self.mount_withdrawals,
            MemberReader::MountUnlink => self.mount_unlink,
            MemberReader::MountReplacement => self.mount_replacement,
            MemberReader::MetadataPresence => self.metadata_presence,
            MemberReader::StreamDelivery => self.stream_delivery,
            MemberReader::PrivateMounts => self.private_mounts,
            MemberReader::OriginalMountTarget => self.original_mount_target,
            MemberReader::OriginalMountAdoption => self.original_mount_adoption,
            MemberReader::OriginalMountReconciliation => self.original_mount_reconciliation,
        }
    }

    #[cfg(feature = "consensus")]
    pub(crate) fn for_member(replica_control: bool, mask: u16) -> Self {
        Self {
            replica_control,
            founding_mount_grants: super::MemberReader::FoundingMountGrants.included(mask),
            files: super::MemberReader::Files.included(mask),
            mount_references: super::MemberReader::MountReferences.included(mask),
            parent_mounts: super::MemberReader::ParentMounts.included(mask),
            mount_receipts: super::MemberReader::MountReceipts.included(mask),
            mount_declarations: super::MemberReader::MountDeclarations.included(mask),
            mount_withdrawals: super::MemberReader::MountWithdrawals.included(mask),
            mount_unlink: super::MemberReader::MountUnlink.included(mask),
            mount_replacement: super::MemberReader::MountReplacement.included(mask),
            metadata_presence: super::MemberReader::MetadataPresence.included(mask),
            stream_delivery: super::MemberReader::StreamDelivery.included(mask),
            private_mounts: super::MemberReader::PrivateMounts.included(mask),
            original_mount_target: super::MemberReader::OriginalMountTarget.included(mask),
            original_mount_adoption: super::MemberReader::OriginalMountAdoption.included(mask),
            original_mount_reconciliation: super::MemberReader::OriginalMountReconciliation
                .included(mask),
        }
    }
}

#[cfg(feature = "consensus")]
impl MembershipPolicy {
    pub(crate) fn require_managed(self) -> Result<()> {
        if self == Self::FixedLocal {
            return Err(RaftError::Config(
                "isolated root has fixed local membership".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_entry_for_reader(
        self,
        entry: &Entry,
        readers: StorageReaders,
    ) -> Result<()> {
        if entry.get_entry_type() == EntryType::EntryNormal && !entry.data.is_empty() {
            let (_, command) = Command::from_log_data(&entry.data)?;
            let protocol = command.storage_protocol();
            if let Command::RequireMemberReader(reader) = &command {
                if self == Self::Managed && readers.supports(*reader) {
                    return Ok(());
                }
                return Err(RaftError::Config(
                    "membership selection requires a prepared managed member".into(),
                ));
            }
            if let Some(super::storage_protocol::StorageProtocol::LogCodec(codec)) = protocol {
                return if readers.supports(codec) {
                    Ok(())
                } else {
                    Err(RaftError::Config(format!(
                        "{codec:?} requires a prepared reader"
                    )))
                };
            }
            let qualified_replica = readers.replica_control
                && protocol == Some(super::storage_protocol::StorageProtocol::ReplicaControl);
            if let Command::ParentMount(op) = &command {
                if cfg!(all(feature = "grpc", has_protos))
                    && (self == Self::FixedLocal
                        || (readers.parent_mounts
                            && readers.supports(op.reader())
                            && (!matches!(
                                op.as_ref(),
                                super::mount_parent::Operation::AdoptOriginal(_)
                            ) || readers.mount_receipts)))
                {
                    return Ok(());
                }
                return Err(RaftError::Config(
                    "parent mount log requires a qualified namespace reader".into(),
                ));
            }
            if protocol == Some(super::storage_protocol::StorageProtocol::Files) {
                return if self == Self::Managed && readers.files {
                    super::state_machine::file_format::require_file_codec()
                } else {
                    Err(RaftError::Config(
                        "file log requires prepared managed storage".into(),
                    ))
                };
            }
            if let Command::MountReference(operation) = &command {
                if operation.adopts_original()
                    && (self != Self::Managed
                        || !readers.original_mount_adoption
                        || !readers.original_mount_target)
                {
                    return Err(RaftError::Config(
                        "original transfer requires prepared target storage".into(),
                    ));
                }
                if matches!(
                    operation,
                    super::mount_references::Operation::PrivateTransfer { .. }
                ) && (self != Self::Managed
                    || !readers.private_mounts
                    || !readers.mount_references)
                {
                    return Err(RaftError::Config(
                        "private mounts require prepared target storage".into(),
                    ));
                }
                if let Some(reader) = operation.enrollment_reader() {
                    if self != Self::Managed
                        || !readers.supports(reader)
                        || !readers.mount_references
                    {
                        return Err(RaftError::Config(
                            "mount enrollment requires prepared target storage".into(),
                        ));
                    }
                }
                return if self == Self::FixedLocal || readers.mount_references {
                    Ok(())
                } else {
                    Err(RaftError::Config(
                        "mount-reference log requires a prepared target reader".into(),
                    ))
                };
            }
            if self == Self::Managed && protocol.is_some() && !qualified_replica {
                return Err(RaftError::Config(
                    "conditional metadata log requires qualified fixed-local storage".into(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn validate_file_storage(
        self,
        witness: bool,
        prepared: bool,
        enabled: bool,
    ) -> Result<()> {
        if prepared || enabled {
            super::state_machine::file_format::require_file_codec()?;
        }
        if prepared && (witness || self != Self::Managed) {
            return Err(RaftError::Config(
                "prepared file storage requires a full managed member".into(),
            ));
        }
        if enabled && !prepared {
            return Err(RaftError::Config(
                "committed file format requires prepared managed storage".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_storage(
        self,
        config: &RaftConfig,
        storage: &RaftStorage,
        state_machine: &dyn StateMachine,
    ) -> Result<()> {
        let prepared = storage.member_reader_mask()?;
        if (super::MemberReader::ParentMounts.included(prepared)
            || super::MemberReader::MountReceipts.included(prepared)
            || super::MemberReader::MountDeclarations.included(prepared)
            || super::MemberReader::MountWithdrawals.included(prepared)
            || super::MemberReader::MountUnlink.included(prepared)
            || super::MemberReader::MountReplacement.included(prepared))
            && (config.is_witness
                || self != Self::Managed
                || !cfg!(all(feature = "grpc", has_protos)))
        {
            return Err(RaftError::Config(
                "parent mount reader requires a full managed namespace member".into(),
            ));
        }
        if (super::MemberReader::MountReferences.included(prepared)
            || super::MemberReader::PrivateMounts.included(prepared)
            || super::MemberReader::OriginalMountTarget.included(prepared)
            || super::MemberReader::OriginalMountAdoption.included(prepared)
            || super::MemberReader::FoundingMountGrants.included(prepared)
            || super::MemberReader::OriginalMountReconciliation.included(prepared))
            && (config.is_witness || self != Self::Managed)
        {
            return Err(RaftError::Config(
                "prepared mount-reference storage requires a full managed member".into(),
            ));
        }
        let replica_reader = storage.replica_control_reader_required()?;
        self.validate_file_storage(
            config.is_witness,
            super::MemberReader::Files.included(prepared),
            state_machine.file_format_enabled()?,
        )?;
        state_machine
            .validate_storage_reader(self, StorageReaders::for_member(replica_reader, prepared))?;
        if self == Self::Managed {
            let first = storage.first_index_impl()?;
            let last = storage.last_index_impl()?;
            // Only the unapplied suffix can introduce a requirement not already
            // reflected by the state machine's durable format marker.
            let next = first.max(state_machine.last_applied_index().saturating_add(1));
            return self.validate_retained_entries(storage, next, last, None);
        }
        if config.id == 0 || config.is_witness {
            return Err(invalid("requires one local voter and local bootstrap"));
        }
        let state = storage.initial_state_impl()?;
        let first = storage.first_index_impl()?;
        let last = storage.last_index_impl()?;
        if state.conf_state == ConfState::default() {
            if config.skip_bootstrap
                || state.hard_state != Default::default()
                || first != 1
                || last != 0
            {
                return Err(invalid("stored history has no membership"));
            }
        } else {
            require_local(&state.conf_state, config.id)?;
        }
        let snapshot = storage
            .snapshot(0, config.id)
            .map_err(|error| invalid(&format!("read stored snapshot: {error}")))?;
        if snapshot.get_metadata().index > 0 {
            require_local(snapshot.get_metadata().get_conf_state(), config.id)?;
        }
        self.validate_retained_entries(storage, first, last, Some(config.id))
    }

    // Admission covers retained entries that can be replayed or committed later.
    // The reader visits one retained entry at a time.
    fn validate_retained_entries(
        self,
        storage: &RaftStorage,
        next: u64,
        last: u64,
        local_id: Option<u64>,
    ) -> Result<()> {
        let replica_reader = storage.replica_control_reader_required()?;
        let readers = StorageReaders::for_member(replica_reader, storage.member_reader_mask()?);
        storage.visit_entries(next, last, |entry| {
            self.validate_entry_for_reader(entry, readers)?;
            match entry.get_entry_type() {
                EntryType::EntryNormal => {}
                EntryType::EntryConfChange if local_id.is_some() => {
                    let change = ConfChange::parse_from_bytes(&entry.data)
                        .map_err(|error| invalid(&format!("decode stored membership: {error}")))?;
                    if change.get_change_type() != ConfChangeType::AddNode
                        || local_id != Some(change.node_id)
                    {
                        return Err(invalid("stored log changes local membership"));
                    }
                }
                EntryType::EntryConfChangeV2 if local_id.is_some() => {
                    return Err(invalid("stored log contains a membership transition"));
                }
                _ => {}
            }
            Ok(())
        })
    }
}

#[cfg(feature = "consensus")]
fn require_local(state: &ConfState, node_id: u64) -> Result<()> {
    if state.voters != [node_id]
        || !state.learners.is_empty()
        || !state.voters_outgoing.is_empty()
        || !state.learners_next.is_empty()
        || state.auto_leave
    {
        return Err(invalid(
            "stored membership must contain exactly its local voter",
        ));
    }
    Ok(())
}

#[cfg(feature = "consensus")]
fn invalid(reason: &str) -> RaftError {
    RaftError::Config(format!("isolated root: {reason}"))
}
