//! Durable storage formats and membership admission survive log compaction.

use super::{
    conditional_metadata::{self, storage_error},
    control_key, FullStateMachine, Result, SnapshotView, OWNED_CONTROL_NAMESPACES,
};
use crate::raft::{MembershipPolicy, RaftError, StateMachine, StorageReaders};
use redb::ReadableTable;

/// Minimum reader dialect. Declaration order is the monotonic format floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum StorageFormat {
    Conditional,
    GuardedRecords,
    RecordIo,
    ReplicaBinding,
    NodeIdentity,
    ReplicaIssuance,
    ReplicaControlActive,
    SignedCrl,
}

// Mount-reference decoding and the protected-record dialect are independent.
const MEMBER_READERS: &[u8] = b"member-readers-v1\0";
const MEMBER_READERS_WIDE: &[u8] = b"member-readers-v2\0";
const MEMBER_READERS_STREAM: &[u8] = b"member-readers-v4\0";
const MOUNT_READER: &[u8] = b"mount-references-v1\0";

const ORIGINAL_PARENT_READER: &[u8] = b"original-mount-parent-v1\0";
const REPLACEMENT_READER: &[u8] = b"mount-replacement-v1\0";
const UNLINK_READER: &[u8] = b"mount-unlink-v1\0";
const WITHDRAWAL_READER: &[u8] = b"mount-withdrawals-v1\0";
const DECLARATION_READER: &[u8] = b"mount-declarations-v1\0";
const RECEIPT_READER: &[u8] = b"mount-receipts-v1\0";
const PARENT_READER: &[u8] = b"mount-parent-v1\0";

#[derive(Default)]
struct ReaderDomains<'a> {
    selected_members: u16,
    originals: bool,
    unlinks: bool,
    replacements: bool,
    withdrawals: bool,
    declarations: bool,
    reported: bool,
    parent: bool,
    target: bool,
    records: Option<&'a [u8]>,
}

impl<'a> ReaderDomains<'a> {
    fn decode(bytes: Option<&'a [u8]>) -> Result<Self> {
        let Some(bytes) = bytes else {
            return Ok(Self::default());
        };
        if bytes.starts_with(b"member-readers-v3\0") {
            return Err(storage_error("unsupported draft stream reader selection"));
        }
        let stream_format = bytes.starts_with(MEMBER_READERS_STREAM);
        let (selected_members, bytes) = if let Some(tagged) = bytes
            .strip_prefix(MEMBER_READERS_STREAM)
            .or_else(|| bytes.strip_prefix(MEMBER_READERS_WIDE))
        {
            let (mask, rest) = tagged
                .split_first_chunk::<2>()
                .ok_or_else(|| storage_error("missing membership reader selection"))?;
            let value = u16::from_be_bytes(*mask);
            if !stream_format && value <= u8::MAX as u16 {
                return Err(storage_error("invalid wide membership reader selection"));
            }
            (value, rest)
        } else if let Some(tagged) = bytes.strip_prefix(MEMBER_READERS) {
            let (&mask, rest) = tagged
                .split_first()
                .ok_or_else(|| storage_error("missing membership reader selection"))?;
            if mask == 0 {
                return Err(storage_error("empty membership reader selection"));
            }
            (u16::from(mask), rest)
        } else {
            (0, bytes)
        };
        let known = crate::raft::MemberReader::in_mask(selected_members)
            .fold(0, |bits, reader| bits | reader as u16);
        if selected_members != known
            || crate::raft::MemberReader::StreamDelivery.included(selected_members) != stream_format
        {
            return Err(storage_error("unknown membership reader selection"));
        }
        let replacements = bytes.strip_prefix(REPLACEMENT_READER);
        let bytes = replacements.unwrap_or(bytes);
        let unlinks = bytes.strip_prefix(UNLINK_READER);
        let bytes = unlinks.unwrap_or(bytes);
        let originals = bytes.strip_prefix(ORIGINAL_PARENT_READER);
        let bytes = originals.unwrap_or(bytes);
        let withdrawals = bytes.strip_prefix(WITHDRAWAL_READER);
        let bytes = withdrawals.unwrap_or(bytes);
        let declarations = bytes.strip_prefix(DECLARATION_READER);
        let bytes = declarations.unwrap_or(bytes);
        let reports = bytes.strip_prefix(RECEIPT_READER);
        let bytes = reports.unwrap_or(bytes);
        let inner = bytes.strip_prefix(PARENT_READER);
        let records = inner.unwrap_or(bytes);
        let target_inner = records.strip_prefix(MOUNT_READER);
        let records = target_inner.unwrap_or(records);
        Ok(Self {
            selected_members,
            originals: originals.is_some(),
            unlinks: unlinks.is_some(),
            replacements: replacements.is_some(),
            withdrawals: withdrawals.is_some(),
            declarations: declarations.is_some(),
            reported: reports.is_some(),
            parent: inner.is_some(),
            target: target_inner.is_some(),
            records: if records.is_empty()
                && (selected_members != 0 || inner.is_some() || target_inner.is_some())
            {
                None
            } else {
                Some(records)
            },
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        if self.selected_members != 0 {
            if crate::raft::MemberReader::StreamDelivery.included(self.selected_members) {
                bytes.extend_from_slice(MEMBER_READERS_STREAM);
                bytes.extend_from_slice(&self.selected_members.to_be_bytes());
            } else if let Ok(mask) = u8::try_from(self.selected_members) {
                bytes.extend_from_slice(MEMBER_READERS);
                bytes.push(mask);
            } else {
                bytes.extend_from_slice(MEMBER_READERS_WIDE);
                bytes.extend_from_slice(&self.selected_members.to_be_bytes());
            }
        }
        if self.replacements {
            bytes.extend_from_slice(REPLACEMENT_READER);
        }
        if self.unlinks {
            bytes.extend_from_slice(UNLINK_READER);
        }
        if self.originals {
            bytes.extend_from_slice(ORIGINAL_PARENT_READER);
        }
        if self.withdrawals {
            bytes.extend_from_slice(WITHDRAWAL_READER);
        }
        if self.declarations {
            bytes.extend_from_slice(DECLARATION_READER);
        }
        if self.reported {
            bytes.extend_from_slice(RECEIPT_READER);
        }
        if self.parent {
            bytes.extend_from_slice(PARENT_READER);
        }
        if self.target {
            bytes.extend_from_slice(MOUNT_READER);
        }
        bytes.extend_from_slice(self.records.unwrap_or_default());
        bytes
    }
}

impl StorageFormat {
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Conditional => b"conditional-only-v1",
            Self::GuardedRecords => b"guarded-records-v1",
            Self::RecordIo => b"guarded-record-io-v1",
            Self::ReplicaBinding => b"replica-binding-v1",
            Self::NodeIdentity => b"node-identity-v1",
            Self::ReplicaIssuance => b"replica-issuance-v1",
            Self::ReplicaControlActive => b"managed-replica-control-v2",
            Self::SignedCrl => b"signed-crl-control-v1",
        }
    }

    pub(super) fn decode(bytes: Option<&[u8]>) -> Result<Option<Self>> {
        match ReaderDomains::decode(bytes)?.records {
            None => Ok(None),
            Some(b"conditional-only-v1") => Ok(Some(Self::Conditional)),
            Some(b"guarded-records-v1") => Ok(Some(Self::GuardedRecords)),
            Some(b"guarded-record-io-v1") => Ok(Some(Self::RecordIo)),
            Some(b"replica-binding-v1") => Ok(Some(Self::ReplicaBinding)),
            Some(b"node-identity-v1") => Ok(Some(Self::NodeIdentity)),
            Some(b"replica-issuance-v1") => Ok(Some(Self::ReplicaIssuance)),
            Some(b"managed-replica-control-v2") => Ok(Some(Self::ReplicaControlActive)),
            Some(b"signed-crl-control-v1") => Ok(Some(Self::SignedCrl)),
            Some(_) => Err(storage_error("unsupported control storage format")),
        }
    }

    fn validate_policy(self, policy: MembershipPolicy, replica_reader: bool) -> Result<()> {
        if self == Self::SignedCrl && !cfg!(all(feature = "grpc", has_protos)) {
            return Err(RaftError::Config(
                "signed CRL storage requires its native verifier".into(),
            ));
        }
        if policy == MembershipPolicy::Managed
            && replica_reader
            && self == Self::ReplicaControlActive
        {
            return Ok(());
        }
        if policy != MembershipPolicy::FixedLocal {
            let records = match self {
                Self::ReplicaBinding
                | Self::NodeIdentity
                | Self::ReplicaIssuance
                | Self::ReplicaControlActive => "replica-binding records",
                _ => "protected records",
            };
            return Err(RaftError::Config(format!(
                "{records} require qualified fixed-local storage"
            )));
        }
        Ok(())
    }
}

pub(super) fn requirement_key() -> Vec<u8> {
    // Preserve the existing reader admission key. Earlier readers reject an
    // unknown value here before admitting storage or restoring a snapshot.
    control_key(
        conditional_metadata::NAMESPACE,
        "requires:protected-records-v1",
    )
}

fn validate_requirement(
    bytes: Option<&[u8]>,
    policy: MembershipPolicy,
    readers: StorageReaders,
) -> Result<()> {
    let domains = ReaderDomains::decode(bytes)?;
    if domains.selected_members != 0
        && (policy != MembershipPolicy::Managed
            || crate::raft::MemberReader::in_mask(domains.selected_members)
                .any(|reader| !readers.supports(reader)))
    {
        return Err(RaftError::Config(
            "membership selection requires a prepared member reader".into(),
        ));
    }
    if domains.replacements
        && (!domains.declarations
            || (policy != MembershipPolicy::FixedLocal && !readers.mount_replacement))
    {
        return Err(storage_error(
            "mount replacement requires a qualified declaration reader",
        ));
    }
    if domains.unlinks
        && (!domains.withdrawals
            || (policy != MembershipPolicy::FixedLocal && !readers.mount_unlink))
    {
        return Err(storage_error(
            "mount unlink requires a qualified parent reader",
        ));
    }
    if domains.withdrawals
        && (!domains.parent
            || (policy != MembershipPolicy::FixedLocal && !readers.mount_withdrawals))
    {
        return Err(RaftError::Config(
            "mount withdrawals require a qualified parent reader".into(),
        ));
    }
    if domains.declarations
        && (!domains.parent
            || (policy != MembershipPolicy::FixedLocal && !readers.mount_declarations))
    {
        return Err(RaftError::Config(
            "mount declarations require a qualified parent reader".into(),
        ));
    }
    if domains.originals
        && (!domains.reported
            || !domains.parent
            || (policy != MembershipPolicy::FixedLocal && !readers.original_mount_adoption))
    {
        return Err(storage_error(
            "original mount references require a qualified parent reader",
        ));
    }
    if domains.reported
        && (!domains.parent || (policy != MembershipPolicy::FixedLocal && !readers.mount_receipts))
    {
        return Err(RaftError::Config(
            "mount receipt storage requires a qualified parent reader".into(),
        ));
    }
    if domains.parent
        && ((policy != MembershipPolicy::FixedLocal && !readers.parent_mounts)
            || !cfg!(all(feature = "grpc", has_protos)))
    {
        return Err(RaftError::Config(
            "parent mount storage requires a qualified namespace reader".into(),
        ));
    }
    if domains.target && policy != MembershipPolicy::FixedLocal && !readers.mount_references {
        return Err(RaftError::Config(
            "mount-reference storage requires qualified target membership".into(),
        ));
    }
    if let Some(required) = StorageFormat::decode(bytes)? {
        required.validate_policy(policy, readers.replica_control)?;
    }
    Ok(())
}

fn validate_owned_namespaces(
    policy: MembershipPolicy,
    replica_active: bool,
    mount_active: bool,
    parent_active: bool,
    selected_members: u16,
    mut contains: impl FnMut(&[u8], Option<&[u8]>) -> Result<bool>,
) -> Result<()> {
    if mount_active && !crate::raft::MemberReader::PrivateMounts.included(selected_members) {
        for prefix in ["grant/replica/", "cursor/replica/"] {
            if contains(
                &control_key(super::mount_references::NAMESPACE, prefix),
                None,
            )? {
                return Err(RaftError::Config(
                    "private mount rows require selected target readers".into(),
                ));
            }
        }
    }
    if policy == MembershipPolicy::FixedLocal {
        return Ok(());
    }
    let marker = requirement_key();
    for namespace in OWNED_CONTROL_NAMESPACES {
        if parent_active && *namespace == super::mount_parent::NAMESPACE {
            continue;
        }
        if mount_active && *namespace == super::mount_references::NAMESPACE {
            continue;
        }
        if replica_active && *namespace == contracts::constants::CONTROL_NS_REPLICA {
            continue;
        }
        // The reader marker shares a namespace with protected records. Only
        // that exact key is exempt; the format ordinal never grants a domain.
        let except = ((replica_active || mount_active || parent_active || selected_members != 0)
            && *namespace == conditional_metadata::NAMESPACE)
            .then_some(marker.as_slice());
        if contains(&control_key(namespace, ""), except)? {
            return Err(RaftError::Config(format!(
                "{namespace} records require qualified fixed-local storage"
            )));
        }
    }
    Ok(())
}

impl FullStateMachine {
    pub(super) fn require_storage_format_in_txn(
        &self,
        txn: &redb::WriteTransaction,
        required: StorageFormat,
    ) -> Result<()> {
        let mut table = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                self.control_state.name(),
            ))
            .map_err(storage_error)?;
        let key = requirement_key();
        let current = table.get(key.as_slice()).map_err(storage_error)?;
        let bytes = current.as_ref().map(|value| value.value());
        let format = StorageFormat::decode(bytes)?;
        if format.is_none_or(|format| format < required) {
            let mut domains = ReaderDomains::decode(bytes)?;
            domains.records = Some(required.bytes());
            let updated = domains.encode();
            drop(current);
            table
                .insert(key.as_slice(), updated.as_slice())
                .map_err(storage_error)?;
        }
        Ok(())
    }

    pub(super) fn require_membership_reader(
        &self,
        txn: &redb::WriteTransaction,
        reader: crate::raft::MemberReader,
    ) -> Result<super::CommandResult> {
        self.update_reader_domains(txn, |domains| {
            let changed = !reader.included(domains.selected_members);
            domains.selected_members |= reader as u16;
            changed
        })?;
        Ok(super::CommandResult::Success)
    }

    pub(super) fn require_mount_reader(&self, txn: &redb::WriteTransaction) -> Result<()> {
        self.require_namespace_reader(txn, |d| &mut d.target)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn require_parent_reader(&self, txn: &redb::WriteTransaction) -> Result<()> {
        self.require_namespace_reader(txn, |d| &mut d.parent)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn require_original_mount_parent(&self, txn: &redb::WriteTransaction) -> Result<()> {
        self.require_namespace_reader(txn, |d| &mut d.originals)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn require_mount_receipts(&self, txn: &redb::WriteTransaction) -> Result<()> {
        self.require_namespace_reader(txn, |d| &mut d.reported)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn require_mount_replacement(&self, txn: &redb::WriteTransaction) -> Result<()> {
        self.require_namespace_reader(txn, |d| &mut d.replacements)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn require_mount_unlink(&self, txn: &redb::WriteTransaction) -> Result<()> {
        self.require_namespace_reader(txn, |d| &mut d.unlinks)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn require_mount_withdrawals(&self, txn: &redb::WriteTransaction) -> Result<()> {
        self.require_namespace_reader(txn, |d| &mut d.withdrawals)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn require_mount_declarations(&self, txn: &redb::WriteTransaction) -> Result<()> {
        self.require_namespace_reader(txn, |d| &mut d.declarations)
    }

    pub(super) fn member_reader_selected_in(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        reader: crate::raft::MemberReader,
    ) -> Result<bool> {
        let marker = rows
            .get(requirement_key().as_slice())
            .map_err(storage_error)?;
        let domains = ReaderDomains::decode(marker.as_ref().map(|v| v.value()))?;
        Ok(reader.included(domains.selected_members)
            || (reader == crate::raft::MemberReader::OriginalMountAdoption && domains.originals))
    }

    pub(super) fn has_selected_member_readers(&self) -> Result<bool> {
        let marker = self.control_state.get(&requirement_key())?;
        Ok(ReaderDomains::decode(marker.as_deref())?.selected_members != 0)
    }

    #[cfg(feature = "consensus")]
    pub(super) fn committed_membership_readers(&self) -> Result<u16> {
        use crate::raft::MemberReader;
        let marker = self.control_state.get(&requirement_key())?;
        let domains = ReaderDomains::decode(marker.as_deref())?;
        let mut required = domains.selected_members;
        for (active, reader) in [
            (self.file_format_enabled()?, MemberReader::Files),
            (domains.target, MemberReader::MountReferences),
            (domains.parent, MemberReader::ParentMounts),
            (domains.reported, MemberReader::MountReceipts),
            (domains.declarations, MemberReader::MountDeclarations),
            (domains.withdrawals, MemberReader::MountWithdrawals),
            (domains.unlinks, MemberReader::MountUnlink),
            (domains.replacements, MemberReader::MountReplacement),
            (domains.originals, MemberReader::OriginalMountAdoption),
        ] {
            if active {
                required |= reader as u16;
            }
        }
        Ok(required)
    }

    #[cfg(feature = "consensus")]
    pub(super) fn committed_parent_reader(
        &self,
        reader: crate::raft::MemberReader,
    ) -> Result<bool> {
        use crate::raft::MemberReader;
        let marker = self.control_state.get(&requirement_key())?;
        let domains = ReaderDomains::decode(marker.as_deref())?;
        Ok(match reader {
            MemberReader::OriginalMountAdoption => domains.originals,
            MemberReader::ParentMounts => domains.parent,
            MemberReader::MountReceipts => domains.reported,
            MemberReader::MountWithdrawals => domains.withdrawals,
            MemberReader::MountUnlink => domains.unlinks,
            MemberReader::MountReplacement => domains.replacements,
            MemberReader::MountDeclarations => domains.declarations,
            _ => false,
        })
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn accepts_mount_declarations(&self) -> Result<bool> {
        Ok(
            ReaderDomains::decode(self.control_state.get(&requirement_key())?.as_deref())?
                .declarations,
        )
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn reports_mounts(&self) -> Result<bool> {
        Ok(ReaderDomains::decode(self.control_state.get(&requirement_key())?.as_deref())?.reported)
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn mount_readers_in(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    ) -> Result<super::mount_parent::ReaderFeatures> {
        let marker = rows
            .get(requirement_key().as_slice())
            .map_err(storage_error)?;
        let domains = ReaderDomains::decode(marker.as_ref().map(|v| v.value()))?;
        Ok(super::mount_parent::ReaderFeatures {
            receipts: domains.reported,
            replacements: domains.replacements,
            declarations: domains.declarations,
            withdrawals: domains.withdrawals,
        })
    }

    fn require_namespace_reader(
        &self,
        txn: &redb::WriteTransaction,
        select: impl for<'a, 'b> FnOnce(&'a mut ReaderDomains<'b>) -> &'a mut bool,
    ) -> Result<()> {
        self.update_reader_domains(txn, |domains| !std::mem::replace(select(domains), true))
    }

    fn update_reader_domains(
        &self,
        txn: &redb::WriteTransaction,
        update: impl FnOnce(&mut ReaderDomains<'_>) -> bool,
    ) -> Result<()> {
        let mut rows = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                self.control_state.name(),
            ))
            .map_err(storage_error)?;
        let key = requirement_key();
        let current = rows.get(key.as_slice()).map_err(storage_error)?;
        let bytes = current.as_ref().map(|value| value.value());
        StorageFormat::decode(bytes)?;
        let mut domains = ReaderDomains::decode(bytes)?;
        if !update(&mut domains) {
            return Ok(());
        }
        let wrapped = domains.encode();
        drop(current);
        rows.insert(key.as_slice(), wrapped.as_slice())
            .map_err(storage_error)?;
        Ok(())
    }

    pub(super) fn validate_owned_storage_reader(
        &self,
        policy: MembershipPolicy,
        readers: StorageReaders,
    ) -> Result<()> {
        let active = self.read_replica_control_activation()?.is_some();
        let floor = self.control_state.get(&requirement_key())?;
        validate_requirement(floor.as_deref(), policy, readers)?;
        let domains = ReaderDomains::decode(floor.as_deref())?;
        let mount_active = domains.target;
        if ReaderDomains::decode(floor.as_deref())?.parent
            != self.mount_parent_identity()?.is_some()
        {
            return Err(storage_error(
                "parent namespace identity and reader requirement disagree",
            ));
        }
        let orig = self
            .control_state
            .get(&super::mount_parent::original_backup_key())?;
        if domains.originals != orig.is_some() || orig.is_some_and(|b| b.len() != 32) {
            return Err(storage_error(
                "original parent provenance and reader requirement disagree",
            ));
        }
        self.validate_mount_storage(mount_active, domains.selected_members)?;
        validate_owned_namespaces(
            policy,
            active && readers.replica_control,
            mount_active,
            domains.parent,
            domains.selected_members,
            |prefix, except| {
                // At most one excluded marker plus one record per namespace.
                let mut found = false;
                self.control_state.for_each_prefix(prefix, |key, _| {
                    if except == Some(key) {
                        return Ok(true);
                    }
                    found = true;
                    Ok(false)
                })?;
                Ok(found)
            },
        )
    }

    pub(super) fn validate_owned_storage_policy(&self, policy: MembershipPolicy) -> Result<()> {
        self.validate_owned_storage_reader(policy, StorageReaders::default())
    }

    pub(super) fn validate_owned_snapshot_policy(
        &self,
        snapshot: &SnapshotView<'_>,
        policy: MembershipPolicy,
    ) -> Result<()> {
        self.validate_owned_snapshot_reader(snapshot, policy, StorageReaders::default())
    }

    pub(super) fn validate_owned_snapshot_reader(
        &self,
        snapshot: &SnapshotView<'_>,
        policy: MembershipPolicy,
        readers: StorageReaders,
    ) -> Result<()> {
        let marker = String::from_utf8(requirement_key()).map_err(storage_error)?;
        let parent_key =
            String::from_utf8(super::mount_parent::identity_key()).map_err(storage_error)?;
        let incoming = snapshot
            .control_state
            .get(&parent_key)
            .map(|v| bincode::deserialize::<super::mount_parent::Parent>(v))
            .transpose()?;
        let domains = ReaderDomains::decode(snapshot.control_state.get(&marker).copied())?;
        let current = self.control_state.get(&requirement_key())?;
        let current = ReaderDomains::decode(current.as_deref())?;
        if snapshot.last_applied >= self.last_applied_index()
            && current.selected_members & !domains.selected_members != 0
        {
            return Err(storage_error(
                "snapshot removes a committed membership reader",
            ));
        }
        if domains.parent != incoming.is_some()
            || (domains.reported || domains.declarations || domains.withdrawals || domains.unlinks)
                && !domains.parent
            || (snapshot.last_applied >= self.last_applied_index()
                && (self
                    .mount_parent_identity()?
                    .is_some_and(|parent| incoming.as_ref() != Some(&parent))
                    || current.reported && !domains.reported
                    || current.declarations && !domains.declarations
                    || current.replacements && !domains.replacements
                    || current.unlinks && !domains.unlinks
                    || current.withdrawals && !domains.withdrawals))
        {
            return Err(storage_error(
                "snapshot changes the committed mount parent identity or receipt format",
            ));
        }
        let original_key = super::mount_parent::original_backup_key();
        let original = snapshot
            .control_state
            .get(std::str::from_utf8(&original_key).map_err(storage_error)?)
            .copied();
        if domains.originals != original.is_some()
            || original.is_some_and(|b| b.len() != 32)
            || (snapshot.last_applied >= self.last_applied_index()
                && self.mount_parent_identity()?.is_some()
                && self.control_state.get(&original_key)?.as_deref() != original)
        {
            return Err(storage_error(
                "snapshot changes original mount parent provenance",
            ));
        }
        #[cfg(all(feature = "grpc", has_protos))]
        Self::validate_original_mount_rows(snapshot, domains.originals)?;
        self.validate_mount_snapshot(snapshot, domains.target, domains.selected_members)?;
        let incoming = snapshot_activation(snapshot)?;
        if self
            .read_replica_control_activation()?
            .is_some_and(|current| incoming.as_ref() != Some(&current))
        {
            return Err(RaftError::Config(
                "snapshot changes the committed replica activation".into(),
            ));
        }
        validate_snapshot_reader(snapshot, policy, readers)
    }
}

fn snapshot_activation(
    snapshot: &SnapshotView<'_>,
) -> Result<Option<super::ReplicaControlActivation>> {
    let key = String::from_utf8(requirement_key()).map_err(storage_error)?;
    let activation_key =
        String::from_utf8(super::replica_activation::activation_key()).map_err(storage_error)?;
    super::replica_activation::decode_activation(
        snapshot.control_state.get(&key).copied(),
        snapshot.control_state.get(&activation_key).copied(),
    )
}

#[cfg(feature = "consensus")]
pub(crate) fn snapshot_member_readers(data: &[u8]) -> Result<u16> {
    if data.is_empty() {
        return Ok(0);
    }
    let snapshot = SnapshotView::decode(data)?;
    let key = String::from_utf8(requirement_key()).map_err(storage_error)?;
    let domains = ReaderDomains::decode(snapshot.control_state.get(&key).copied())?;
    Ok(domains.selected_members)
}

pub(super) fn validate_witness_image(
    data: &[u8],
    policy: MembershipPolicy,
    readers: StorageReaders,
    raft_index: Option<u64>,
) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let snapshot = SnapshotView::decode(data)?;
    if let Some(index) = raft_index {
        snapshot.validate_raft_cut(index)?;
    }
    validate_snapshot_reader(&snapshot, policy, readers)
}

/// Full replicas and witnesses validate the same incoming reader requirements.
pub(super) fn validate_snapshot_reader(
    snapshot: &SnapshotView<'_>,
    policy: MembershipPolicy,
    readers: StorageReaders,
) -> Result<()> {
    let active = snapshot_activation(snapshot)?.is_some();
    let key = String::from_utf8(requirement_key()).map_err(storage_error)?;
    let floor = snapshot.control_state.get(&key).copied();
    let domains = ReaderDomains::decode(floor)?;
    let mount_active = domains.target;
    validate_requirement(floor, policy, readers)?;
    #[cfg(all(feature = "grpc", has_protos))]
    FullStateMachine::validate_declared_replacements(snapshot, domains.replacements)?;
    validate_owned_namespaces(
        policy,
        active && readers.replica_control,
        mount_active,
        domains.parent,
        domains.selected_members,
        |prefix, except| {
            Ok(snapshot
                .control_state
                .keys()
                .any(|key| key.as_bytes().starts_with(prefix) && except != Some(key.as_bytes())))
        },
    )
}

#[cfg(test)]
mod managed_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        raft::{Command, StateMachine},
        storage::RedbStore,
    };

    #[test]
    fn storage_format_is_monotonic_and_aborted_upgrades_leave_no_requirement() {
        let store = RedbStore::open_temporary().unwrap();
        let state = FullStateMachine::new(&store).unwrap();
        {
            let txn = state.control_state.raw_db().begin_write().unwrap();
            state
                .require_storage_format_in_txn(&txn, StorageFormat::ReplicaBinding)
                .unwrap();
            txn.abort().unwrap();
        }
        assert!(state
            .control_state
            .get(&requirement_key())
            .unwrap()
            .is_none());
        for floor in [
            StorageFormat::Conditional,
            StorageFormat::GuardedRecords,
            StorageFormat::RecordIo,
            StorageFormat::ReplicaBinding,
            StorageFormat::NodeIdentity,
            StorageFormat::ReplicaIssuance,
        ] {
            let txn = state.control_state.raw_db().begin_write().unwrap();
            state.require_storage_format_in_txn(&txn, floor).unwrap();
            txn.commit().unwrap();
            // Exercise the actual writers that could otherwise overwrite a
            // replica requirement with an older protected-record requirement.
            let txn = state.control_state.raw_db().begin_write().unwrap();
            state
                .adopt_protected_in_txn(&txn, "/later", None, [7; 16])
                .unwrap();
            state
                .require_storage_format_in_txn(&txn, StorageFormat::Conditional)
                .unwrap();
            if floor >= StorageFormat::RecordIo {
                state.mark_record_io_owner_in_txn(&txn, "/owner").unwrap();
            }
            txn.commit().unwrap();
            assert_eq!(
                state
                    .control_state
                    .get(&requirement_key())
                    .unwrap()
                    .as_deref(),
                Some(floor.bytes())
            );
        }
    }

    #[test]
    fn unknown_format_refuses_boot_snapshot_and_upgrade_even_when_fixed_local() {
        let store = RedbStore::open_temporary().unwrap();
        let state = FullStateMachine::new(&store).unwrap();
        state
            .control_state
            .set(&requirement_key(), b"future-reader-format")
            .unwrap();
        for policy in [MembershipPolicy::FixedLocal, MembershipPolicy::Managed] {
            assert!(state
                .validate_membership_policy(policy)
                .unwrap_err()
                .to_string()
                .contains("unsupported control storage format"));
            assert!(state
                .validate_snapshot_membership(&state.snapshot().unwrap(), policy)
                .unwrap_err()
                .to_string()
                .contains("unsupported control storage format"));
        }
        let txn = state.control_state.raw_db().begin_write().unwrap();
        assert!(state
            .require_storage_format_in_txn(&txn, StorageFormat::ReplicaBinding)
            .is_err());
        txn.abort().unwrap();
        assert_eq!(
            state
                .control_state
                .get(&requirement_key())
                .unwrap()
                .as_deref(),
            Some(b"future-reader-format".as_slice())
        );
    }

    #[test]
    fn ordinary_control_namespaces_and_similar_names_remain_managed() {
        let directory = tempfile::tempdir().unwrap();
        let store = RedbStore::open(directory.path().join("state")).unwrap();
        let mut state = FullStateMachine::new(&store).unwrap();
        for (index, namespace) in [
            contracts::CONTROL_NS_AUTH.to_owned(),
            format!("{}-other", OWNED_CONTROL_NAMESPACES[0]),
            format!("{}-other", OWNED_CONTROL_NAMESPACES[1]),
        ]
        .into_iter()
        .enumerate()
        {
            state
                .apply(
                    index as u64 + 1,
                    &Command::PutControlState {
                        namespace,
                        key: "ordinary".into(),
                        value: b"preserved".to_vec(),
                        if_absent: false,
                    },
                )
                .unwrap();
        }
        state
            .validate_membership_policy(MembershipPolicy::Managed)
            .unwrap();
        state
            .validate_snapshot_membership(&state.snapshot().unwrap(), MembershipPolicy::Managed)
            .unwrap();
    }
}
