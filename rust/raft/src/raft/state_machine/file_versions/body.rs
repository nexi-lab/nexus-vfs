//! Resolve a published file against its immutable body in the same redb read view.

use super::BodyRef;
use super::{failed, object, page, FileView, Object, Result, PAGE};
use redb::{ReadableTable, TableDefinition};

pub(super) type Root = [u8; 32];
pub(super) const HEAD_PREFIX: &[u8] = b"h/";

pub(in crate::raft::state_machine) fn binding(path: &str) -> Vec<u8> {
    [HEAD_PREFIX, path.as_bytes()].concat()
}

pub(in crate::raft::state_machine) fn bound(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    path: &str,
) -> Result<Option<Root>> {
    rows.get(binding(path).as_slice())
        .map_err(failed)?
        .map(|value| Root::try_from(value.value()).map_err(failed))
        .transpose()
}

pub(in crate::raft::state_machine) fn take_binding(
    rows: &mut redb::Table<'_, &[u8], &[u8]>,
    path: &str,
) -> Result<Option<Root>> {
    rows.remove(binding(path).as_slice())
        .map_err(failed)?
        .map(|row| Root::try_from(row.value()).map_err(failed))
        .transpose()
}

fn prefix(id: &str) -> Vec<u8> {
    [
        b"i/".as_slice(),
        &(id.len() as u64).to_be_bytes(),
        id.as_bytes(),
    ]
    .concat()
}

pub(super) fn imported(id: &str, root: &Root) -> Vec<u8> {
    let mut key = prefix(id);
    key.extend_from_slice(root);
    key
}

pub(super) fn scoped(id: &str, root: Option<&Root>) -> Vec<u8> {
    match root {
        Some(root) => imported(id, root),
        None => object(id),
    }
}

pub(super) fn has_import(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    id: &str,
) -> Result<bool> {
    let prefix = prefix(id);
    super::super::table_has_prefix(rows, &prefix)
}

/// ObjectStore callers can supply just the old handle. Such a read is
/// defined only when the handle selects a single body in this zone.
pub(super) fn by_handle(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    id: &str,
) -> Result<Option<Object>> {
    if let Some(value) = rows.get(object(id).as_slice()).map_err(failed)? {
        return Object::decode(value.value()).map(Some);
    }
    let matches = rows
        .range(imported(id, &[0; 32]).as_slice()..=imported(id, &[255; 32]).as_slice())
        .map_err(failed)?;
    let mut published = None;
    for row in matches {
        let (_, value) = row.map_err(failed)?;
        let descriptor = Object::decode(value.value())?;
        if let Object::Published { .. } = descriptor {
            if published.is_some() {
                return Err(failed("content ID identifies multiple imported bodies"));
            }
            published = Some(descriptor);
        }
    }
    Ok(published)
}

impl FileView {
    pub fn file_body(&self, id: &str, offset: u64, length: Option<u64>) -> Result<Vec<u8>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let descriptor = by_handle(&rows, id)?.ok_or_else(|| failed("version absent"))?;
        Self::read_extents(&rows, descriptor, offset, length)
    }

    pub fn body_ref(&self, path: &str, id: String) -> Result<BodyRef> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        Ok(BodyRef {
            id,
            imported: bound(&rows, path)?,
        })
    }

    pub fn version_body(
        &self,
        id: &str,
        root: Option<&Root>,
        offset: u64,
        length: Option<u64>,
    ) -> Result<Vec<u8>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        Self::read_bound(&rows, id, root, offset, length)
    }

    pub fn head_body(&self, path: &str, id: &str, range: contracts::FileRange) -> Result<Vec<u8>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let root = bound(&rows, path)?;
        Self::read_bound(&rows, id, root.as_ref(), range.offset, range.length)
    }

    pub(super) fn read_bound(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        id: &str,
        root: Option<&Root>,
        offset: u64,
        length: Option<u64>,
    ) -> Result<Vec<u8>> {
        let address = scoped(id, root);
        let row = rows
            .get(address.as_slice())
            .map_err(failed)?
            .ok_or_else(|| failed("file head has no published body"))?;
        Self::read_extents(rows, Object::decode(row.value())?, offset, length)
    }

    fn read_extents(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        descriptor: Object,
        offset: u64,
        length: Option<u64>,
    ) -> Result<Vec<u8>> {
        let Object::Published { size, stage, .. } = descriptor else {
            return Err(failed("import incomplete"));
        };
        let span = contracts::FileRange { offset, length }.within(size);
        let mut cursor = span.start;
        let end = span.end;
        let mut data = Vec::new();
        data.try_reserve_exact(usize::try_from(end - cursor).map_err(failed)?)
            .map_err(failed)?;
        while cursor < end {
            let start = cursor / PAGE as u64 * PAGE as u64;
            let value = rows
                .get(page(stage, start).as_slice())
                .map_err(failed)?
                .ok_or_else(|| failed("published extent absent"))?;
            let bytes = value.value();
            if bytes.len() as u64 != (size - start).min(PAGE as u64) {
                return Err(failed("invalid extent length"));
            }
            let skip = (cursor - start) as usize;
            let take = (end - cursor).min((bytes.len() - skip) as u64) as usize;
            data.extend_from_slice(&bytes[skip..skip + take]);
            cursor += take as u64;
        }
        Ok(data)
    }
}

#[cfg(test)]
mod qualification;
