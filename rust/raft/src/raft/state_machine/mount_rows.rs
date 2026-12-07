use crate::raft::{RaftError, Result};
use redb::{ReadableTable, Table};
use serde::{de::DeserializeOwned, Serialize};

pub(super) type Rows<'a> = Table<'a, &'static [u8], &'static [u8]>;

pub(super) fn failed(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("mount references: {error}"))
}

pub(super) fn read<T: DeserializeOwned>(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<Option<T>> {
    rows.get(key)
        .map_err(failed)?
        .map(|row| bincode::deserialize(row.value()).map_err(failed))
        .transpose()
}

pub(super) fn put<T: Serialize>(rows: &mut Rows<'_>, key: &[u8], value: &T) -> Result<()> {
    rows.insert(key, bincode::serialize(value)?.as_slice())
        .map_err(failed)?;
    Ok(())
}
