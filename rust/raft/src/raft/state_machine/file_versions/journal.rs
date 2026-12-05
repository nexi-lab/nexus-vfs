use super::{failed, refuse, CommandResult, Result};
use redb::ReadableTable;
use serde::{Deserialize, Serialize};

pub use super::super::file_format::{Change, Id, JournalPosition, VersionImage, VersionSide};

mod history;
pub(super) use history::recorded_file;
pub use history::FileHistory;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub enum FileChangeKind {
    Write,
    Attributes,
    Unlink,
    MoveFrom {
        to: String,
    },
    MoveTo {
        from: String,
    },
    Restore {
        source: JournalPosition,
        side: VersionSide,
    },
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub kind: FileChangeKind,
    pub participant: Option<Id>,
    pub event: Id,
    pub path: String,
    pub before: Option<VersionImage>,
    pub after: Option<VersionImage>,
}

fn participant(owner: &Id) -> Vec<u8> {
    [b"journal/participant/".as_slice(), owner].concat()
}
fn binding(path: &str) -> Vec<u8> {
    [b"journal/path/".as_slice(), path.as_bytes()].concat()
}
// A namespace mutation intersects the named entry, its ancestors and its descendants.
fn any_overlapping_owner(
    rows: &redb::Table<'_, &[u8], &[u8]>,
    path: &str,
    mut matches: impl FnMut(Id) -> bool,
) -> Result<bool> {
    let mut key = binding(path);
    let base = key.len() - path.len();
    for length in std::iter::once(path.len())
        .chain(path.rmatch_indices('/').map(|(i, _)| i).filter(|i| *i > 0))
    {
        if bound_owner(rows, &key[..base + length])?.is_some_and(&mut matches) {
            return Ok(true);
        }
    }
    if !path.ends_with('/') {
        key.push(b'/');
    }
    for item in rows.range::<&[u8]>(key.as_slice()..).map_err(failed)? {
        let (name, value) = item.map_err(failed)?;
        if !name.value().starts_with(&key) {
            break;
        }
        if matches(Id::try_from(value.value()).map_err(failed)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(all(feature = "grpc", has_protos))]
pub(in crate::raft::state_machine) fn overlaps_binding(
    rows: &redb::Table<'_, &[u8], &[u8]>,
    path: &str,
) -> Result<bool> {
    Ok(has_bindings(rows)? && any_overlapping_owner(rows, path, |_| true)?)
}

type Admission<T> = std::result::Result<T, CommandResult>;

fn mutation_owner(
    rows: &redb::Table<'_, &[u8], &[u8]>,
    paths: &[&str],
    requested: Option<Id>,
) -> Result<Admission<Option<Id>>> {
    let mut owner = requested;
    if has_bindings(rows)? {
        for path in paths {
            let conflict = any_overlapping_owner(rows, path, |id| match owner {
                Some(active) => active != id,
                None => {
                    owner = Some(id);
                    false
                }
            })?;
            if conflict {
                return Ok(Err(refuse(
                    "namespace changes span different active snapshot transactions",
                )));
            }
        }
    }
    if let Some(id) = owner {
        if !rows
            .get(participant(&id).as_slice())
            .map_err(failed)?
            .is_some_and(|r| r.value() == [1])
        {
            return Ok(Err(refuse("snapshot participant is not active")));
        }
    }
    Ok(Ok(owner))
}

fn valid_event(id: &Id) -> bool {
    id[6] >> 4 == 7 && id[8] >> 6 == 2
}

const RECORD_PREFIX: &[u8] = b"journal/change/";
type Slot = [u8; 16];

fn slot(index: u64, ordinal: u64) -> Slot {
    let mut slot = [0; 16];
    slot[..8].copy_from_slice(&index.to_be_bytes());
    slot[8..].copy_from_slice(&ordinal.to_be_bytes());
    slot
}

fn record_key(slot: &Slot) -> Vec<u8> {
    [RECORD_PREFIX, slot].concat()
}

fn participant_key(owner: &Id, slot: &Slot) -> Vec<u8> {
    [b"journal/member/".as_slice(), owner, slot].concat()
}

fn read_record(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    slot: &Slot,
) -> Result<Option<Entry>> {
    rows.get(record_key(slot).as_slice())
        .map_err(failed)?
        .map(|raw| bincode::deserialize(raw.value()).map_err(failed))
        .transpose()
}

fn bound_owner(rows: &redb::Table<'_, &[u8], &[u8]>, key: &[u8]) -> Result<Option<Id>> {
    rows.get(key)
        .map_err(failed)?
        .map(|v| Id::try_from(v.value()).map_err(failed))
        .transpose()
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
    kind: FileChangeKind,
    owner: Option<Id>,
    path: &'a str,
    event: Id,
}

pub(super) fn admit<'a>(
    rows: &redb::Table<'_, &[u8], &[u8]>,
    path: &'a str,
    change: &Change,
    kind: FileChangeKind,
) -> Result<Admission<Recorder<'a>>> {
    let owner = match mutation_owner(rows, &[path], change.transaction)? {
        Ok(owner) => owner,
        Err(refused) => return Ok(Err(refused)),
    };
    if !valid_event(&change.event) {
        return Ok(Err(refuse("invalid file change event ID")));
    }
    Ok(Ok(Recorder {
        kind,
        owner,
        path,
        event: change.event,
    }))
}

impl Recorder<'_> {
    pub(super) fn record(
        self,
        rows: &mut redb::Table<'_, &[u8], &[u8]>,
        index: u64,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
        roots: (Option<super::body::Root>, Option<super::body::Root>),
    ) -> Result<()> {
        self.record_at(rows, index, 0, before, after, roots)
    }

    fn record_at(
        self,
        rows: &mut redb::Table<'_, &[u8], &[u8]>,
        index: u64,
        ordinal: u64,
        before: Option<&[u8]>,
        after: Option<&[u8]>,
        roots: (Option<super::body::Root>, Option<super::body::Root>),
    ) -> Result<()> {
        #[cfg(all(test, feature = "grpc", has_protos))]
        super::journal_tests::stop_child("after-selection", 71);
        let slot = slot(index, ordinal);
        if let Some(owner) = self.owner {
            let key = binding(self.path);
            if rows.get(key.as_slice()).map_err(failed)?.is_none() {
                rows.insert(key.as_slice(), owner.as_slice())
                    .map_err(failed)?;
            }
            rows.insert(participant_key(&owner, &slot).as_slice(), &[][..])
                .map_err(failed)?;
        }
        let entry = Entry {
            kind: self.kind,
            participant: self.owner,
            event: self.event,
            path: self.path.to_owned(),
            before: VersionImage::capture(before, roots.0),
            after: VersionImage::capture(after, roots.1),
        };
        rows.insert(
            record_key(&slot).as_slice(),
            bincode::serialize(&entry).map_err(failed)?.as_slice(),
        )
        .map_err(failed)?;
        #[cfg(all(test, feature = "grpc", has_protos))]
        super::journal_tests::stop_child("after-journal", 72);
        Ok(())
    }
}

pub(in crate::raft::state_machine) fn has_bindings(
    rows: &redb::Table<'_, &[u8], &[u8]>,
) -> Result<bool> {
    super::super::table_has_prefix(rows, b"journal/path/")
}

/// Journal the namespace move in the same apply transaction as its rows. If any
/// affected path belongs to a participant, both ends of every move join it.
#[cfg(all(feature = "grpc", has_protos))]
pub(in crate::raft::state_machine) fn record_rename(
    rows: &mut redb::Table<'_, &[u8], &[u8]>,
    index: u64,
    event: &Id,
    roots: [&str; 2],
    changes: &[super::super::metadata_rename::MovedRow],
) -> Result<Option<CommandResult>> {
    use sha2::{Digest, Sha256};
    let owner = match mutation_owner(rows, &roots, None)? {
        Ok(owner) => owner,
        Err(refused) => return Ok(Some(refused)),
    };
    if !valid_event(event) {
        return Ok(Some(refuse("invalid file change event ID")));
    }
    let mut timestamp = [0u8; 8];
    timestamp[2..].copy_from_slice(&event[..6]);
    let milliseconds = u64::from_be_bytes(timestamp);
    let deltas = changes.iter().flat_map(|change| {
        [
            (
                change.source.as_str(),
                change.source.as_str(),
                FileChangeKind::MoveFrom {
                    to: change.target.clone(),
                },
                Some(change.original.as_slice()),
                None,
            ),
            (
                change.target.as_str(),
                change.source.as_str(),
                FileChangeKind::MoveTo {
                    from: change.source.clone(),
                },
                change.replacement.as_deref(),
                Some(change.selected.as_slice()),
            ),
        ]
    });
    for (ordinal, (path, source, kind, before, after)) in deltas.enumerate() {
        // Preserve proposal time and give every changed canonical name its own stable ID on all replicas.
        let digest = Sha256::new()
            .chain_update(event)
            .chain_update(path.as_bytes())
            .finalize();
        let random = digest[..10].try_into().map_err(failed)?;
        let id = uuid::Builder::from_unix_timestamp_millis(milliseconds, random).into_uuid();
        let before_root = super::body::bound(rows, path)?;
        let after_root = if after.is_some() {
            super::body::bound(rows, source)?
        } else {
            None
        };
        Recorder {
            kind,
            owner,
            path,
            event: *id.as_bytes(),
        }
        .record_at(
            rows,
            index,
            ordinal as u64,
            before,
            after,
            (before_root, after_root),
        )?;
    }
    Ok(None)
}

#[cfg(any(test, feature = "file-publication-test-support"))]
pub(super) fn entries(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    owner: &Id,
) -> Result<Vec<Entry>> {
    read_entries(rows, owner, |_, entry| entry)
}

fn read_entries<T, C: FromIterator<T>>(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    owner: &Id,
    select: impl Fn(Slot, Entry) -> T,
) -> Result<C> {
    let start = participant_key(owner, &[0; 16]);
    let end = participant_key(owner, &[255; 16]);
    let prefix_len = start.len() - 16;
    rows.range(start.as_slice()..=end.as_slice())
        .map_err(failed)?
        .map(|row| {
            let (key, _) = row.map_err(failed)?;
            let slot = key.value()[prefix_len..].try_into().map_err(failed)?;
            let entry = read_record(rows, &slot)?
                .filter(|entry| entry.participant.as_ref() == Some(owner))
                .ok_or_else(|| failed("snapshot index has no matching file change"))?;
            Ok(select(slot, entry))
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
    let paths: std::collections::BTreeSet<_> = read_entries(rows, owner, |_, entry| entry.path)?;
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
