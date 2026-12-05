use super::{
    decode_header, encode_header, failed, header, page, refuse, CommandResult, Result,
    MAX_STAGING_BYTES, PAGE,
};
use redb::{ReadableTable, Table};

/// A staging command advances a single contiguous prefix in one apply transaction.
pub(super) fn write(
    rows: &mut Table<'_, &[u8], &[u8]>,
    stage: u64,
    continuation: Option<u64>,
    bytes: &[u8],
) -> Result<CommandResult> {
    if bytes.len() > MAX_STAGING_BYTES {
        return Ok(refuse("staging extent is too large"));
    }
    let key = header(stage);
    let offset = match continuation {
        Some(offset) => {
            let prefix = rows
                .get(key.as_slice())
                .map_err(failed)?
                .map(|row| decode_header(row.value()))
                .transpose()?;
            if prefix != Some((offset, 0))
                || offset == 0
                || offset % PAGE as u64 != 0
                || bytes.is_empty()
            {
                return Ok(refuse("extent does not extend this open version"));
            }
            offset
        }
        None => {
            if rows.get(key.as_slice()).map_err(failed)?.is_some() {
                return Err(failed("reused stage ID"));
            }
            0
        }
    };
    let Some(end) = offset.checked_add(bytes.len() as u64) else {
        return Ok(refuse("file too large"));
    };
    for (n, chunk) in bytes.chunks(PAGE).enumerate() {
        let key = page(stage, offset + (n * PAGE) as u64);
        rows.insert(key.as_slice(), chunk).map_err(failed)?;
    }
    rows.insert(key.as_slice(), encode_header(end, 0).as_slice())
        .map_err(failed)?;
    Ok(match continuation {
        Some(_) => CommandResult::Success,
        None => CommandResult::Value(stage.to_be_bytes().to_vec()),
    })
}
