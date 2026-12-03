use super::{failed, refuse, CommandResult, Result};
use redb::ReadableTable;
use serde::{Deserialize, Serialize};

pub type Id = [u8; 16];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Change {
    pub transaction: Option<Id>,
    pub event: Id,
}

impl Change {
    pub fn proposed(transaction: Option<Id>) -> Self {
        Self {
            transaction,
            event: *uuid::Uuid::now_v7().as_bytes(),
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub event: Id,
    pub path: String,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

fn participant(owner: &Id) -> Vec<u8> {
    [b"journal/participant/".as_slice(), owner].concat()
}
fn binding(path: &str) -> Vec<u8> {
    [b"journal/path/".as_slice(), path.as_bytes()].concat()
}
#[cfg(all(feature = "grpc", has_protos))]
pub(super) fn tracks_path(rows: &redb::Table<'_, &[u8], &[u8]>, path: &str) -> Result<bool> {
    Ok(rows
        .get(binding(path).as_slice())
        .map_err(failed)?
        .is_some())
}

fn entry_key(owner: &Id, index: u64) -> Vec<u8> {
    [b"journal/entry/".as_slice(), owner, &index.to_be_bytes()].concat()
}

pub(super) fn open(rows: &mut redb::Table<'_, &[u8], &[u8]>, owner: &Id) -> Result<CommandResult> {
    let key = participant(owner);
    let active = rows
        .get(key.as_slice())
        .map_err(failed)?
        .map(|v| v.value() == [1]);
    match active {
        Some(false) => return Ok(refuse("snapshot participant is closed")),
        Some(true) => {}
        None => {
            rows.insert(key.as_slice(), &[1u8][..]).map_err(failed)?;
        }
    }
    Ok(CommandResult::Success)
}

pub(super) struct Recorder<'a> {
    owner: Id,
    key: Vec<u8>,
    new_binding: bool,
    path: &'a str,
    event: Id,
}

pub(super) fn admit<'a>(
    rows: &redb::Table<'_, &[u8], &[u8]>,
    path: &'a str,
    change: &Change,
) -> Result<std::result::Result<Option<Recorder<'a>>, CommandResult>> {
    let key = binding(path);
    let current = rows
        .get(key.as_slice())
        .map_err(failed)?
        .map(|v| Id::try_from(v.value()).map_err(failed))
        .transpose()?;
    let owner = match (change.transaction, current) {
        (Some(wanted), Some(active)) if wanted != active => {
            return Ok(Err(refuse("path already tracked")))
        }
        (Some(wanted), _) => wanted,
        (None, Some(active)) => active,
        (None, None) => return Ok(Ok(None)),
    };
    if !rows
        .get(participant(&owner).as_slice())
        .map_err(failed)?
        .is_some_and(|r| r.value() == [1])
    {
        return Ok(Err(refuse("snapshot participant is not active")));
    }
    if change.event[6] >> 4 != 7 || change.event[8] >> 6 != 2 {
        return Ok(Err(refuse("invalid snapshot event ID")));
    }
    Ok(Ok(Some(Recorder {
        owner,
        key,
        new_binding: current.is_none(),
        path,
        event: change.event,
    })))
}

impl Recorder<'_> {
    pub(super) fn record(
        self,
        rows: &mut redb::Table<'_, &[u8], &[u8]>,
        index: u64,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
    ) -> Result<()> {
        #[cfg(all(test, feature = "grpc", has_protos))]
        super::journal_tests::stop_child("after-selection", 71);
        if self.new_binding {
            rows.insert(self.key.as_slice(), self.owner.as_slice())
                .map_err(failed)?;
        }
        let entry = Entry {
            event: self.event,
            path: self.path.to_owned(),
            before: before.map(Vec::from),
            after: after.map(Vec::from),
        };
        rows.insert(
            entry_key(&self.owner, index).as_slice(),
            bincode::serialize(&entry).map_err(failed)?.as_slice(),
        )
        .map_err(failed)?;
        #[cfg(all(test, feature = "grpc", has_protos))]
        super::journal_tests::stop_child("after-journal", 72);
        Ok(())
    }
}

pub(super) fn entries(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    owner: &Id,
) -> Result<Vec<Entry>> {
    read_entries(rows, owner, |entry| entry)
}

fn read_entries<T, C: FromIterator<T>>(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    owner: &Id,
    select: impl Fn(Entry) -> T,
) -> Result<C> {
    rows.range(entry_key(owner, 0).as_slice()..=entry_key(owner, u64::MAX).as_slice())
        .map_err(failed)?
        .map(|row| {
            let (_, value) = row.map_err(failed)?;
            bincode::deserialize(value.value())
                .map(&select)
                .map_err(failed)
        })
        .collect()
}

pub(super) fn commit(
    rows: &mut redb::Table<'_, &[u8], &[u8]>,
    owner: &Id,
) -> Result<CommandResult> {
    let active = rows
        .get(participant(owner).as_slice())
        .map_err(failed)?
        .map(|r| r.value() == [1]);
    match active {
        None => return Ok(refuse("snapshot participant is missing")),
        Some(false) => return Ok(CommandResult::Success),
        Some(true) => {}
    }
    let paths: std::collections::BTreeSet<_> = read_entries(rows, owner, |entry| entry.path)?;
    for path in paths {
        let key = binding(&path);
        if !rows
            .get(key.as_slice())
            .map_err(failed)?
            .is_some_and(|r| r.value() == owner)
        {
            return Err(failed("snapshot participant lost its tracked path"));
        }
        rows.remove(key.as_slice()).map_err(failed)?;
    }
    rows.insert(participant(owner).as_slice(), &[0u8][..])
        .map_err(failed)?;
    Ok(CommandResult::Success)
}
