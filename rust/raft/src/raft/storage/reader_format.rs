//! The local reader floor is carried by the mandatory log-boundary record.

use super::*;
use crate::raft::MemberReader;

const FILE_FORMAT: &[u8; 8] = b"NXRFMT07";
pub(super) const REPLICA_CONTROL: u16 = 1;
const FILE_BODIES: u16 = MemberReader::Files as u16;
const MOUNT_REFERENCES: u16 = MemberReader::MountReferences as u16;
const MOUNT_FORMAT: &[u8; 8] = b"NXRMNT01";
const LEGACY_READERS: u16 = BOTH
    | MOUNT_REFERENCES
    | MemberReader::ParentMounts as u16
    | MemberReader::MountReceipts as u16
    | MemberReader::MountDeclarations as u16
    | MemberReader::MountWithdrawals as u16;
const WIDE_READERS: u16 = LEGACY_READERS
    | MemberReader::PrivateMounts as u16
    | MemberReader::OriginalMountTarget as u16
    | MemberReader::OriginalMountAdoption as u16
    | MemberReader::OriginalMountReconciliation as u16
    | MemberReader::FoundingMountGrants as u16
    | MemberReader::MountUnlink as u16
    | MemberReader::MountReplacement as u16
    | MemberReader::MetadataPresence as u16;
const ALL_READERS: u16 = WIDE_READERS | MemberReader::StreamDelivery as u16;
const BOTH: u16 = REPLICA_CONTROL | FILE_BODIES;
const MEMBER_FORMAT: &[u8; 8] = b"NXRMEM01";
const WIDE_MEMBER_FORMAT: &[u8; 8] = b"NXRMEM02";
const STREAM_MEMBER_FORMAT: &[u8; 8] = b"NXRMEM04";
const VERSIONED_INDEX: &[u8; 8] = b"NXRIDX01";

#[derive(Clone, Copy)]
pub(super) struct LogBoundary {
    pub(super) index: u64,
    requirements: u16,
    legacy_membership: Option<u16>,
}

impl LogBoundary {
    pub(super) fn decode(bytes: Option<&[u8]>) -> Result<Self> {
        let Some(bytes) = bytes else {
            return Ok(Self {
                index: 1,
                requirements: 0,
                legacy_membership: None,
            });
        };
        let member_format = if bytes.len() == 18 && bytes.starts_with(MEMBER_FORMAT) {
            Some((
                u16::from(bytes[8]),
                u16::from(bytes[9]),
                LEGACY_READERS,
                &bytes[10..],
            ))
        } else if bytes.len() == 20
            && (bytes.starts_with(WIDE_MEMBER_FORMAT) || bytes.starts_with(STREAM_MEMBER_FORMAT))
        {
            let required = u16::from_be_bytes([bytes[8], bytes[9]]);
            let stream = bytes.starts_with(STREAM_MEMBER_FORMAT);
            if required & !LEGACY_READERS == 0
                || MemberReader::StreamDelivery.included(required) != stream
            {
                return Err(RaftError::Storage(
                    "invalid wide membership reader format".into(),
                ));
            }
            Some((
                required,
                u16::from_be_bytes([bytes[10], bytes[11]]),
                if stream { ALL_READERS } else { WIDE_READERS },
                &bytes[12..],
            ))
        } else {
            None
        };
        if let Some((required, legacy, known, index)) = member_format {
            if required & !known != 0
                || required & !REPLICA_CONTROL == 0
                || legacy & (REPLICA_CONTROL | !required | !LEGACY_READERS) != 0
            {
                return Err(RaftError::Storage(
                    "invalid Raft membership reader bits".into(),
                ));
            }
            return Ok(Self {
                index: u64::from_be_bytes(index.try_into().expect("validated index width")),
                requirements: required,
                legacy_membership: Some(legacy),
            });
        }
        let (index, requirements) = match bytes.len() {
            8 => (bytes, 0),
            16 if bytes.starts_with(VERSIONED_INDEX) => (&bytes[8..], REPLICA_CONTROL),
            17 if bytes.starts_with(FILE_FORMAT)
                && matches!(u16::from(bytes[8]), FILE_BODIES | BOTH) =>
            {
                (&bytes[9..], u16::from(bytes[8]))
            }
            17 if bytes.starts_with(MOUNT_FORMAT)
                && (MOUNT_REFERENCES..=LEGACY_READERS).contains(&u16::from(bytes[8])) =>
            {
                (&bytes[9..], u16::from(bytes[8]))
            }
            _ => {
                return Err(RaftError::Storage(
                    "unsupported Raft log-boundary format".into(),
                ))
            }
        };
        Ok(Self {
            index: u64::from_be_bytes(index.try_into().expect("validated index width")),
            requirements,
            legacy_membership: None,
        })
    }

    pub(super) fn with_reader(mut self, reader: MemberReader) -> Vec<u8> {
        self.requirements |= reader as u16;
        self.encode()
    }

    /// Whether the previous release reads this record: it knows the plain
    /// index and the replica-control reader, and refuses every other floor.
    pub(super) fn released(self) -> bool {
        self.legacy_membership.is_none() && self.requirements & !REPLICA_CONTROL == 0
    }

    fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(18);
        if let Some(legacy) = self.legacy_membership {
            if self.requirements & !LEGACY_READERS != 0 {
                bytes.extend_from_slice(
                    if MemberReader::StreamDelivery.included(self.requirements) {
                        STREAM_MEMBER_FORMAT
                    } else {
                        WIDE_MEMBER_FORMAT
                    },
                );
                bytes.extend_from_slice(&self.requirements.to_be_bytes());
                bytes.extend_from_slice(&legacy.to_be_bytes());
            } else {
                bytes.extend_from_slice(MEMBER_FORMAT);
                bytes.extend_from_slice(&[self.requirements as u8, legacy as u8]);
            }
            bytes.extend_from_slice(&self.index.to_be_bytes());
            return bytes;
        }
        match self.requirements {
            0 => {}
            REPLICA_CONTROL => bytes.extend_from_slice(VERSIONED_INDEX),
            FILE_BODIES | BOTH => {
                bytes.extend_from_slice(FILE_FORMAT);
                bytes.push(self.requirements as u8);
            }
            MOUNT_REFERENCES..=LEGACY_READERS => {
                bytes.extend_from_slice(MOUNT_FORMAT);
                bytes.push(self.requirements as u8);
            }
            _ => unreachable!("reader requirements validated on decode"),
        }
        bytes.extend_from_slice(&self.index.to_be_bytes());
        bytes
    }
}

impl RaftStorage {
    /// Persist the reader format required before this node can qualify for
    /// replica-control activation. This upgrades the local storage format;
    /// the replicated activation and authenticated member checks are separate.
    /// Earlier readers reject the mandatory index record before starting Raft,
    /// including when the node uses a witness state machine.
    pub fn prepare_replica_control_reader(&self) -> Result<()> {
        self.update_log_boundary(None, REPLICA_CONTROL)
    }

    /// Inspect the durable local reader requirement without granting activation.
    pub fn replica_control_reader_required(&self) -> Result<bool> {
        Ok(
            LogBoundary::decode(self.state.get(KEY_FIRST_INDEX)?.as_deref())?.requirements
                & REPLICA_CONTROL
                != 0,
        )
    }

    /// Require a file-capable reader on subsequent local opens. May be
    /// prepared independently from fixed-local control-plane qualification.
    pub fn prepare_file_reader(&self) -> Result<()> {
        self.prepare_member_reader(MemberReader::Files)
    }

    pub fn file_reader_required(&self) -> Result<bool> {
        Ok(MemberReader::Files.included(self.member_reader_mask()?))
    }

    /// Persist the target-reference reader requirement on this member’s own disk.
    pub fn prepare_mount_reference_reader(&self) -> Result<()> {
        self.prepare_member_reader(MemberReader::MountReferences)
    }

    pub fn mount_reference_reader_required(&self) -> Result<bool> {
        Ok(MemberReader::MountReferences.included(self.member_reader_mask()?))
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn cold_mount_reader_required(
        path: &std::path::Path,
        access: crate::raft::zone_persistence::ColdRead,
    ) -> Result<bool> {
        access.read(&path.join(RAFT_DB_FILE), |txn| {
            let table = txn
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(TREE_STATE))
                .map_err(|error| RaftError::Storage(error.to_string()))?;
            let value = table
                .get(KEY_FIRST_INDEX)
                .map_err(|error| RaftError::Storage(error.to_string()))?;
            let boundary = LogBoundary::decode(value.as_ref().map(|row| row.value()))?;
            Ok(MemberReader::MountReferences.included(boundary.requirements))
        })
    }

    pub(crate) fn membership_reader_baseline(&self) -> Result<u16> {
        let boundary = LogBoundary::decode(self.state.get(KEY_FIRST_INDEX)?.as_deref())?;
        Ok(boundary
            .legacy_membership
            .unwrap_or(boundary.requirements & !REPLICA_CONTROL))
    }

    pub(crate) fn prepare_local_reader(&self, reader: MemberReader) -> Result<()> {
        let boundary = LogBoundary::decode(self.state.get(KEY_FIRST_INDEX)?.as_deref())?;
        if boundary.legacy_membership.is_some() && reader.included(boundary.requirements) {
            return Ok(());
        }
        self.write_boundary(None, reader as u16, true)
    }

    pub(crate) fn member_reader_mask(&self) -> Result<u16> {
        let all = LogBoundary::decode(self.state.get(KEY_FIRST_INDEX)?.as_deref())?.requirements;
        Ok(all & (ALL_READERS & !REPLICA_CONTROL))
    }

    pub(crate) fn prepare_member_reader(&self, reader: MemberReader) -> Result<()> {
        if reader as u16 & !LEGACY_READERS != 0 {
            return Err(RaftError::UnsupportedOperation(
                "reader requires explicit group selection",
            ));
        }
        self.update_log_boundary(None, reader as u16)
    }

    pub(super) fn update_log_boundary(&self, index: Option<u64>, upgrade: u16) -> Result<()> {
        self.write_boundary(index, upgrade, false)
    }

    fn write_boundary(&self, index: Option<u64>, upgrade: u16, local_only: bool) -> Result<()> {
        let txn = self
            .state
            .raw_db()
            .begin_write()
            .map_err(to_storage_error)?;
        {
            let mut table = txn
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                    self.state.name(),
                ))
                .map_err(to_storage_error)?;
            let current = table.get(KEY_FIRST_INDEX).map_err(to_storage_error)?;
            let mut boundary = LogBoundary::decode(current.as_ref().map(|value| value.value()))?;
            drop(current);
            let released = boundary.released();
            boundary.index = index.unwrap_or(boundary.index);
            if local_only {
                boundary
                    .legacy_membership
                    .get_or_insert(boundary.requirements & !REPLICA_CONTROL);
            } else if let Some(legacy) = &mut boundary.legacy_membership {
                *legacy |= upgrade & !REPLICA_CONTROL;
            }
            boundary.requirements |= upgrade;
            // Every raise of the floor is written here.
            if released && !boundary.released() && !self.upgrade.is_allowed() {
                return Err(RaftError::StorageUpgradeNotAllowed);
            }
            table
                .insert(KEY_FIRST_INDEX, boundary.encode().as_slice())
                .map_err(to_storage_error)?;
        }
        txn.commit().map_err(to_storage_error)
    }

    pub(super) fn first_index_bytes(&self, current: Option<&[u8]>, index: u64) -> Result<Vec<u8>> {
        let mut boundary = LogBoundary::decode(current)?;
        boundary.index = index;
        Ok(boundary.encode())
    }
}

fn to_storage_error(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("Raft reader format: {error}"))
}

#[cfg(test)]
mod tests;
