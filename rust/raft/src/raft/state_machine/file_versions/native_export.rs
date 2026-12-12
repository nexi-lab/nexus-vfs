//! A data-zone selection owns the catalog of one member's native export.
use super::super::{file_format::Id, table_has_prefix};
use super::{
    failed, refuse, CommandResult, FullStateMachine, NativeEntry, NativeExport, NativeSelection,
    Result,
};
use redb::{ReadableDatabase, ReadableTable, Table, TableDefinition, WriteTransaction};
use std::collections::BTreeMap;

const SELECTED: &[u8] = b"native/selected/";
const ENTRIES: &[u8] = b"native/entries/";
const RECLAIM_BATCH: usize = 64;
const VACANCY_REVISION: &[u8] = b"native/vacancy";

#[derive(Debug, PartialEq, Eq)]
pub enum NativeExportState {
    Vacant(u64),
    Selected(NativeSelection),
}

impl NativeExportState {
    pub fn revision(&self) -> u64 {
        match self {
            Self::Vacant(revision) => *revision,
            Self::Selected(selection) => selection.revision,
        }
    }
}

fn state(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<NativeExportState> {
    if let Some(selected) = selection(rows, key)? {
        return Ok(NativeExportState::Selected(selected));
    }
    let revision = match rows.get(VACANCY_REVISION).map_err(failed)? {
        Some(row) => u64::from_be_bytes(row.value().try_into().map_err(failed)?),
        None => 0,
    };
    Ok(NativeExportState::Vacant(revision))
}

fn system_path(path: &str) -> bool {
    contracts::is_system_path(path) || path == contracts::SYSTEM_PATH_PREFIX.trim_end_matches('/')
}

fn valid_path(path: &str) -> bool {
    contracts::validate_zone_path(path).is_ok() && !system_path(path)
}

/// Group installations at one exact canonical zone root in one ordered range.
fn root_key(prefix: &[u8], root: &str) -> Result<Vec<u8>> {
    if !valid_path(root) {
        return Err(failed("invalid native export root"));
    }
    Ok(selection_prefix(prefix, root))
}

fn selection_prefix(prefix: &[u8], root: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + root.len() + 1 + 8);
    key.extend_from_slice(prefix);
    key.extend_from_slice(root.as_bytes());
    key.push(0); // A canonical zone path cannot contain NUL.
    key
}

impl NativeSelection {
    pub fn attached_receipt(&self) -> Result<Option<kernel::abc::meta_store::NativeMountReceipt>> {
        let revision = std::num::NonZeroU64::new(self.revision)
            .ok_or_else(|| failed("invalid native selection revision"))?;
        if self.request == [0; 16] {
            return Err(failed("invalid native installation ID"));
        }
        Ok(self
            .attached
            .then_some(kernel::abc::meta_store::NativeMountReceipt {
                installation: self.request,
                revision,
            }))
    }
}

impl NativeExport {
    fn key(&self, prefix: &[u8]) -> Result<Vec<u8>> {
        if self.member == 0 {
            return Err(failed("invalid native export member"));
        }
        let mut key = root_key(prefix, &self.root)?;
        key.extend_from_slice(&self.member.to_be_bytes());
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
    expected_revision: u64,
    request: Id,
    attached: bool,
) -> Result<CommandResult> {
    let Ok(key) = export.key(SELECTED) else {
        return Ok(refuse("invalid native export"));
    };
    if request == [0; 16] {
        return Ok(refuse("native selection requires a request ID"));
    }
    let current = state(rows, &key)?;
    if let NativeExportState::Selected(selected) = &current {
        if selected.request == request {
            return Ok(if selected.attached == attached {
                CommandResult::Value(bincode::serialize(selected).map_err(failed)?)
            } else {
                refuse("native selection request changed")
            });
        }
    }
    if current.revision() != expected_revision {
        return Ok(refuse("native export selection changed"));
    }
    if !attached && !matches!(current, NativeExportState::Selected(s) if s.attached) {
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

pub(in crate::raft::state_machine) fn has_attachment(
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
    index: u64,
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
    if !current.attached && !table_has_prefix(rows, &start)? {
        // A missing root compares against this zone-wide revision. Older
        // first-time installations still lose their comparison after GC.
        rows.remove(key.as_slice()).map_err(failed)?;
        rows.insert(VACANCY_REVISION, index.to_be_bytes().as_slice())
            .map_err(failed)?;
    }
    Ok(CommandResult::Value(
        (retired.len() as u64).to_be_bytes().to_vec(),
    ))
}

fn vacant(
    namespace: &impl ReadableTable<&'static [u8], &'static [u8]>,
    path: &str,
    directory: bool,
    native_root: &str,
) -> Result<bool> {
    if namespace.get(path.as_bytes()).map_err(failed)?.is_some() {
        return Ok(false);
    }
    super::namespace::can_place(namespace, path, directory, |ancestor, row| {
        ancestor.len() <= native_root.len() || !super::super::mount_projection::is_declaration(row)
    })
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
                &export.root,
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

fn attached_sources(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    prefix: &[u8],
) -> Result<BTreeMap<u64, kernel::abc::meta_store::NativeMountReceipt>> {
    let mut sources = BTreeMap::new();
    for row in rows.range::<&[u8]>(prefix..).map_err(failed)? {
        let (key, raw) = row.map_err(failed)?;
        let Some(member) = key.value().strip_prefix(prefix) else {
            break;
        };
        let member = u64::from_be_bytes(member.try_into().map_err(failed)?);
        let selected: NativeSelection = bincode::deserialize(raw.value()).map_err(failed)?;
        if member == 0 {
            return Err(failed("invalid native selection"));
        }
        if let Some(receipt) = selected.attached_receipt()? {
            sources.insert(member, receipt);
        }
    }
    Ok(sources)
}

impl FullStateMachine {
    /// Installed members and their committed selections at this exact root in one applied image.
    pub fn applied_native_sources(
        &self,
        root: &str,
    ) -> Result<BTreeMap<u64, kernel::abc::meta_store::NativeMountReceipt>> {
        let prefix = root_key(SELECTED, root)?;
        let txn = self.file_versions.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        if !super::super::file_format::file_format_enabled_in(&rows)? {
            return Err(crate::raft::RaftError::UnsupportedOperation(
                "native export selections require the zone file format",
            ));
        }
        attached_sources(&rows, &prefix)
    }

    /// Resolve a canonical zone key against committed native roots and namespace
    /// boundaries in one database image. A more specific mount owns its subtree.
    pub fn native_sources_covering(
        &self,
        owner_zone: Option<&str>,
        path: &str,
        lookup: kernel::abc::meta_store::NativeLookup,
    ) -> Result<Option<kernel::abc::meta_store::NativeSources>> {
        use crate::transport::proto::nexus::core::FileMetadata;
        use prost::Message;
        contracts::validate_zone_path(path).map_err(failed)?;
        if system_path(path) || contracts::is_managed_content_path(path) {
            return Ok(None);
        }
        let view = self.file_view()?;
        let rows = view
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&view.table_name))
            .map_err(failed)?;
        if !super::super::file_format::file_format_enabled_in(&rows)?
            || rows.get(super::ZONE_PUBLICATION).map_err(failed)?.is_some()
            || self.protected_in_read(&view.txn, path)?
        {
            return Ok(None);
        }
        let namespace = view
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&view.metadata))
            .map_err(failed)?;
        let file = lookup == kernel::abc::meta_store::NativeLookup::File;
        // A child registration left behind below an intervening declaration
        // cannot become an ingress route back into the parent zone.
        let parts = std::iter::once("/")
            .chain(path.match_indices('/').skip(1).map(|(end, _)| &path[..end]))
            .chain((path != "/").then_some(path));
        let mut driver = None;
        for prefix in parts {
            if let Some(row) = namespace.get(prefix.as_bytes()).map_err(failed)? {
                if file && prefix == path {
                    return Ok(None);
                }
                let meta = FileMetadata::decode(row.value()).map_err(failed)?;
                if super::super::mount_projection::is_declaration(&meta) {
                    if Some(meta.target_zone_id.as_str()) != owner_zone {
                        return Ok(None);
                    }
                    driver = Some(prefix);
                }
                if prefix != path && !super::namespace::can_have_children(meta.entry_type) {
                    return Ok(None);
                }
            }
        }
        // A same-zone declaration selects the driver installed at that exact site.
        // An empty or withdrawn site cannot inherit an enclosing disk.
        let mut candidate = driver.unwrap_or(path);
        loop {
            let members = attached_sources(&rows, &selection_prefix(SELECTED, candidate))?;
            if !members.is_empty() {
                // Mount roots and implicit VFS directories already own their names.
                if file
                    && (candidate == path
                        || table_has_prefix(&namespace, format!("{path}/").as_bytes())?)
                {
                    return Ok(None);
                }
                return Ok(Some(kernel::abc::meta_store::NativeSources {
                    root: candidate.to_owned(),
                    members,
                }));
            }
            if driver.is_some() || candidate == "/" {
                break;
            }
            candidate = candidate.rsplit_once('/').map_or("/", |(parent, _)| {
                if parent.is_empty() {
                    "/"
                } else {
                    parent
                }
            });
        }
        Ok(None)
    }

    /// The local applied predecessor for a conditional installation. The Raft
    /// command compares it again at apply, including after a leader change.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn native_mount_predecessor(&self, export: &NativeExport) -> Result<Option<u64>> {
        let view = self.file_view()?;
        let rows = view
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&view.table_name))
            .map_err(failed)?;
        if !super::super::file_format::file_format_enabled_in(&rows)?
            || rows.get(super::ZONE_PUBLICATION).map_err(failed)?.is_some()
        {
            return Ok(None);
        }
        Ok(Some(state(&rows, &export.key(SELECTED)?)?.revision()))
    }

    pub fn native_selection(&self, export: &NativeExport) -> Result<NativeExportState> {
        let txn = self.file_versions.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        state(&rows, &export.key(SELECTED)?)
    }

    /// Resolve the source's catalog entry and intervening mount declarations in one view.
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
            || !vacant(
                &namespace,
                path,
                entry == NativeEntry::Directory,
                &export.root,
            )?
        {
            return Ok(None);
        }
        Ok(Some(entry))
    }
}

#[cfg(test)]
mod tests;
