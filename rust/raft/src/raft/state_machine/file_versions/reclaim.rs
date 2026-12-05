use super::{decode_header, encode_header, failed, header, page, CommandResult, Result, PAGE};
use redb::ReadableTable;

// Limit each committed deletion to at most one MiB of provisional file data.
const PAGES_PER_APPLY: usize = 4;

/// Open stages grow monotonically. Once reclamation wins the comparison, the
/// second header field names the remaining prefix and fences publication and
/// extension. Published versions have no provisional header.
pub(super) fn unpublished(
    rows: &mut redb::Table<'_, &[u8], &[u8]>,
    stage: u64,
    observed_size: u64,
) -> Result<CommandResult> {
    let key = header(stage);
    let current = rows
        .get(key.as_slice())
        .map_err(failed)?
        .map(|row| decode_header(row.value()))
        .transpose()?;
    let Some((size, reclaim_prefix)) = current else {
        return Ok(CommandResult::Success);
    };
    if size != observed_size {
        return Ok(CommandResult::Success);
    }
    let mut remaining = if reclaim_prefix == 0 {
        size
    } else {
        reclaim_prefix
    };
    for _ in 0..PAGES_PER_APPLY {
        if remaining == 0 {
            break;
        }
        let offset = (remaining - 1) / PAGE as u64 * PAGE as u64;
        let bytes = rows
            .remove(page(stage, offset).as_slice())
            .map_err(failed)?
            .ok_or_else(|| failed("unpublished file page missing during reclamation"))?;
        if bytes.value().len() as u64 != remaining - offset {
            return Err(failed(
                "unpublished file page length changed during reclamation",
            ));
        }
        remaining = offset;
    }
    if remaining == 0 {
        rows.remove(key.as_slice()).map_err(failed)?;
    } else {
        rows.insert(key.as_slice(), encode_header(size, remaining).as_slice())
            .map_err(failed)?;
    }
    Ok(CommandResult::Success)
}

#[cfg(feature = "file-publication-test-support")]
impl super::FileView {
    /// Inspect the next provisional header in this snapshot without reading page bodies.
    pub fn next_provisional_stage(&self, after: Option<u64>) -> Result<Option<(u64, u64)>> {
        use redb::TableDefinition;
        use std::ops::Bound::{Excluded, Included};
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let previous = after.map(header);
        let start = previous
            .as_deref()
            .map_or(Included(b"v/".as_slice()), Excluded);
        let mut headers = rows
            .range::<&[u8]>((start, Excluded(b"v0".as_slice())))
            .map_err(failed)?;
        let Some(next) = headers.next() else {
            return Ok(None);
        };
        let (key, value) = next.map_err(failed)?;
        let raw = key
            .value()
            .strip_prefix(b"v/")
            .ok_or_else(|| failed("invalid stage key"))?;
        let stage =
            u64::from_str_radix(std::str::from_utf8(raw).map_err(failed)?, 16).map_err(failed)?;
        let (size, _) = decode_header(value.value())?;
        Ok(Some((stage, size)))
    }
}
