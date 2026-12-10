//! The local reader floor is carried by the mandatory log-boundary record.

use super::*;

const REPLICA_INDEX: &[u8; 8] = b"NXRIDX01";
const READER_SET_INDEX: &[u8; 8] = b"NXRIDX02";

#[derive(Clone, Copy)]
#[repr(u8)]
enum Reader {
    ReplicaControl = 1,
    AdvisoryLease = 2,
}

#[derive(Clone, Copy)]
pub(super) struct LogBoundary {
    pub(super) index: u64,
    readers: u8,
}

impl LogBoundary {
    pub(super) fn decode(bytes: Option<&[u8]>) -> Result<Self> {
        let Some(bytes) = bytes else {
            return Ok(Self {
                index: 1,
                readers: 0,
            });
        };
        const LEASE: u8 = Reader::AdvisoryLease as u8;
        const BOTH: u8 = LEASE | Reader::ReplicaControl as u8;
        let (index, readers) = match bytes.len() {
            8 => (bytes, 0),
            16 if bytes.starts_with(REPLICA_INDEX) => (&bytes[8..], Reader::ReplicaControl as u8),
            17 if bytes.starts_with(READER_SET_INDEX) && matches!(bytes[8], LEASE | BOTH) => {
                (&bytes[9..], bytes[8])
            }
            _ => {
                return Err(RaftError::Storage(
                    "unsupported Raft log-boundary format".into(),
                ))
            }
        };
        Ok(Self {
            index: u64::from_be_bytes(index.try_into().expect("validated index width")),
            readers,
        })
    }

    fn requires(self, reader: Reader) -> bool {
        self.readers & reader as u8 != 0
    }

    fn encode(self) -> Vec<u8> {
        let prefix: &[u8] = if self.requires(Reader::AdvisoryLease) {
            READER_SET_INDEX
        } else if self.requires(Reader::ReplicaControl) {
            REPLICA_INDEX
        } else {
            &[]
        };
        let has_mask = self.requires(Reader::AdvisoryLease);
        let mut bytes = Vec::with_capacity(prefix.len() + usize::from(has_mask) + 8);
        bytes.extend_from_slice(prefix);
        if has_mask {
            bytes.push(self.readers);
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
        self.update_log_boundary(None, Some(Reader::ReplicaControl))
    }

    /// Inspect the durable local reader requirement without granting activation.
    pub fn replica_control_reader_required(&self) -> Result<bool> {
        self.reader_required(Reader::ReplicaControl)
    }

    /// Require a lease-aware reader on all subsequent opens of this disk.
    /// This local transaction does not activate lease commands in the zone.
    pub fn prepare_advisory_lease_reader(&self) -> Result<()> {
        self.update_log_boundary(None, Some(Reader::AdvisoryLease))
    }

    pub fn advisory_lease_reader_required(&self) -> Result<bool> {
        self.reader_required(Reader::AdvisoryLease)
    }

    fn reader_required(&self, reader: Reader) -> Result<bool> {
        Ok(LogBoundary::decode(self.state.get(KEY_FIRST_INDEX)?.as_deref())?.requires(reader))
    }

    pub(super) fn set_first_index(&self, index: u64) -> Result<()> {
        self.update_log_boundary(Some(index), None)
    }

    pub(super) fn initialize_log_boundary(&self) -> Result<()> {
        self.update_log_boundary(None, None)
    }

    fn update_log_boundary(&self, index: Option<u64>, required: Option<Reader>) -> Result<()> {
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
            boundary.index = index.unwrap_or(boundary.index);
            if let Some(reader) = required {
                boundary.readers |= reader as u8;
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
