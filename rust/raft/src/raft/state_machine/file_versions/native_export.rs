//! A data-zone selection owns the catalog of one member's native export.
use super::super::{file_format::Id, table_has_prefix};
use super::{
    failed, refuse, CommandResult, FullStateMachine, NativeEntry, NativeExport, NativeSelection,
    Result,
};
use redb::{ReadableDatabase, ReadableTable, Table, TableDefinition, WriteTransaction};

pub(super) const PREFIX: &[u8] = b"native/";
const SELECTED: &[u8] = b"native/selected/";
const ENTRIES: &[u8] = b"native/entries/";
const RECLAIM_BATCH: usize = 64;

fn valid_path(path: &str) -> bool {
    contracts::validate_zone_path(path).is_ok()
        && !contracts::is_system_path(path)
        && path != contracts::SYSTEM_PATH_PREFIX.trim_end_matches('/')
}

impl NativeExport {
    fn key(&self, prefix: &[u8]) -> Result<Vec<u8>> {
        if self.member == 0 || !valid_path(&self.root) {
            return Err(failed("invalid native export"));
        }
        let mut key = prefix.to_vec();
        key.extend_from_slice(&self.member.to_be_bytes());
        key.extend_from_slice(self.root.as_bytes());
        Ok(key)
    }

    fn child<'a>(&self, path: &'a str) -> Option<&'a str> {
        let suffix = path
            .strip_prefix(self.root.trim_end_matches('/'))?
            .strip_prefix('/')?;
        (!suffix.is_empty() && valid_path(path)).then_some(suffix)
    }

    fn generations(&self) -> Result<Vec<u8>> {
        let mut key = self.key(ENTRIES)?;
        key.push(0);
        Ok(key)
    }

    fn catalog(&self, revision: u64) -> Result<Vec<u8>> {
        let mut key = self.generations()?;
        key.extend_from_slice(&revision.to_be_bytes());
        Ok(key)
    }
}

fn selection(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<Option<NativeSelection>> {
    rows.get(key)
        .map_err(failed)?
        .map(|raw| bincode::deserialize(raw.value()).map_err(failed))
        .transpose()
}

pub(super) fn select(
    rows: &mut Table<'_, &[u8], &[u8]>,
    index: u64,
    export: &NativeExport,
    previous: Option<&NativeSelection>,
    request: Id,
    attached: bool,
) -> Result<CommandResult> {
    let Ok(key) = export.key(SELECTED) else {
        return Ok(refuse("invalid native export"));
    };
    if request == [0; 16] {
        return Ok(refuse("native selection requires a request ID"));
    }
    let current = selection(rows, &key)?;
    if let Some(selected) = current.as_ref().filter(|s| s.request == request) {
        return Ok(if selected.attached == attached {
            CommandResult::Value(bincode::serialize(selected).map_err(failed)?)
        } else {
            refuse("native selection request changed")
        });
    }
    if current.as_ref() != previous {
        return Ok(refuse("native export selection changed"));
    }
    if !attached && !current.is_some_and(|s| s.attached) {
        return Ok(refuse("no native export is attached"));
    }
    let value = bincode::serialize(&NativeSelection {
        revision: index,
        request,
        attached,
    })
    .map_err(failed)?;
    rows.insert(key.as_slice(), value.as_slice())
        .map_err(failed)?;
    Ok(CommandResult::Value(value))
}

pub(super) fn has_attachment(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<bool> {
    for row in rows.range::<&[u8]>(SELECTED..).map_err(failed)? {
        let (key, value) = row.map_err(failed)?;
        if !key.value().starts_with(SELECTED) {
            break;
        }
        if bincode::deserialize::<NativeSelection>(value.value())
            .map_err(failed)?
            .attached
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn reclaim(
    rows: &mut Table<'_, &[u8], &[u8]>,
    export: &NativeExport,
) -> Result<CommandResult> {
    let Ok(key) = export.key(SELECTED) else {
        return Ok(refuse("invalid native export"));
    };
    let Some(current) = selection(rows, &key)? else {
        return Ok(CommandResult::Value(0u64.to_be_bytes().to_vec()));
    };
    let start = export.generations()?;
    let end = export.catalog(current.revision)?;
    let retired = rows
        .range::<&[u8]>(start.as_slice()..end.as_slice())
        .map_err(failed)?
        .take(RECLAIM_BATCH)
        .map(|row| row.map(|(k, _)| k.value().to_vec()).map_err(failed))
        .collect::<Result<Vec<_>>>()?;
    for key in &retired {
        rows.remove(key.as_slice()).map_err(failed)?;
    }
    Ok(CommandResult::Value(
        (retired.len() as u64).to_be_bytes().to_vec(),
    ))
}

fn vacant(
    namespace: &impl ReadableTable<&'static [u8], &'static [u8]>,
    path: &str,
    directory: bool,
) -> Result<bool> {
    if namespace.get(path.as_bytes()).map_err(failed)?.is_some() {
        return Ok(false);
    }
    super::namespace::can_place(namespace, path, directory)
}

impl FullStateMachine {
    pub(super) fn observe_native(
        &self,
        txn: &WriteTransaction,
        rows: &mut Table<'_, &[u8], &[u8]>,
        export: &NativeExport,
        selected: &NativeSelection,
        path: &str,
        entry: &NativeEntry,
    ) -> Result<CommandResult> {
        let Ok(key) = export.key(SELECTED) else {
            return Ok(refuse("invalid native export"));
        };
        if !selected.attached || selection(rows, &key)?.as_ref() != Some(selected) {
            return Ok(refuse("native export selection changed"));
        }
        let Some(child) = export.child(path) else {
            return Ok(refuse("path outside native export"));
        };
        let directory = match entry {
            NativeEntry::Directory => true,
            NativeEntry::File { backend_path, size } => {
                if backend_path.is_empty()
                    || contracts::validate_zone_path(&format!("/{backend_path}")).is_err()
                    || *size > i64::MAX as u64
                {
                    return Ok(refuse("invalid native file reference"));
                }
                false
            }
        };
        if contracts::is_managed_content_path(path)
            || self.protected_in_txn(txn, path)?
            || !vacant(
                &txn.open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
                    .map_err(failed)?,
                path,
                directory,
            )?
        {
            return Ok(refuse("native path is occupied or reserved"));
        }
        let mut key = export.catalog(selected.revision)?;
        let base = key.len();
        key.extend_from_slice(child.as_bytes());
        for (end, _) in child.match_indices('/') {
            if let Some(parent) = rows.get(&key[..base + end]).map_err(failed)? {
                if bincode::deserialize::<NativeEntry>(parent.value()).map_err(failed)?
                    != NativeEntry::Directory
                {
                    return Ok(refuse("native parent is a file"));
                }
            }
        }
        if let Some(current) = rows.get(key.as_slice()).map_err(failed)? {
            return Ok(CommandResult::Value(current.value().to_vec()));
        }
        if !directory {
            key.push(b'/');
            if table_has_prefix(rows, &key)? {
                return Ok(refuse("native directory has children"));
            }
            key.pop();
        }
        let image = bincode::serialize(entry).map_err(failed)?;
        rows.insert(key.as_slice(), image.as_slice())
            .map_err(failed)?;
        Ok(CommandResult::Success)
    }
}

impl FullStateMachine {
    pub fn native_selection(&self, export: &NativeExport) -> Result<Option<NativeSelection>> {
        let txn = self.file_versions.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        selection(&rows, &export.key(SELECTED)?)
    }

    /// The current source's catalog entry, in this same immutable database view.
    pub fn native_observation(
        &self,
        export: &NativeExport,
        path: &str,
    ) -> Result<Option<NativeEntry>> {
        let child = export
            .child(path)
            .ok_or_else(|| failed("path outside native export"))?;
        let txn = self.file_versions.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        let Some(selected) = selection(&rows, &export.key(SELECTED)?)?.filter(|s| s.attached)
        else {
            return Ok(None);
        };
        let mut key = export.catalog(selected.revision)?;
        key.extend_from_slice(child.as_bytes());
        let Some(raw) = rows.get(key.as_slice()).map_err(failed)? else {
            return Ok(None);
        };
        let entry: NativeEntry = bincode::deserialize(raw.value()).map_err(failed)?;
        let namespace = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?;
        if self.protected_in_read(&txn, path)?
            || !vacant(&namespace, path, entry == NativeEntry::Directory)?
        {
            return Ok(None);
        }
        Ok(Some(entry))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Operation;
    use super::*;
    use crate::raft::{Command, StateMachine};
    use crate::storage::RedbStore;

    #[test]
    fn observed_and_absent_reserved_names_share_the_namespace_policy() {
        let db = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&db).unwrap();
        sm.prepare_format_fixture();
        let export = NativeExport {
            member: 1,
            root: "/".into(),
        };
        let op = |op| Command::FileVersion(op);
        let selected = op(Operation::SelectNativeExport {
            export: export.clone(),
            previous: None,
            request: [1; 16],
            attached: true,
        });
        let CommandResult::Value(raw) = sm.apply(1, &selected).unwrap() else {
            panic!("selection refused")
        };
        let selected: NativeSelection = bincode::deserialize(&raw).unwrap();
        let observe = |name: &str| {
            op(Operation::ObserveNative {
                export: export.clone(),
                selected: selected.clone(),
                path: name.into(),
                entry: NativeEntry::Directory,
            })
        };
        assert!(matches!(
            sm.apply(2, &observe("/already")).unwrap(),
            CommandResult::Success
        ));
        for (index, name) in [(3, "/already"), (4, "/empty")] {
            let guard = Command::AdoptProtectedMetadata {
                key: name.into(),
                expected_image: None,
                incarnation: [2; 16],
            };
            assert!(matches!(
                sm.apply(index, &guard).unwrap(),
                CommandResult::ProtectedMetadata { protected: true }
            ));
        }
        for (index, name) in [
            (5, "/empty"),
            (6, "/already"),
            (7, contracts::MANAGED_CONTENT_ROOT),
            (8, "/__sys__/locks"),
        ] {
            assert!(
                matches!(
                    sm.apply(index, &observe(name)).unwrap(),
                    CommandResult::Error(_)
                ),
                "{name}"
            );
            assert_eq!(sm.get_metadata(name).unwrap(), None);
        }
        assert_eq!(sm.native_observation(&export, "/already").unwrap(), None);
        assert_eq!(sm.native_observation(&export, "/empty").unwrap(), None);
        assert_eq!(sm.native_selection(&export).unwrap(), Some(selected));
    }
}
