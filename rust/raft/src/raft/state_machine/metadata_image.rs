use crate::raft::{RaftError, Result};
use prost::encoding::{decode_key, skip_field, DecodeContext};

/// Rewrite only the selected protobuf fields, preserving every other encoded field.
pub(super) fn replace_fields(old: &[u8], new: &[u8], tags: &[u32]) -> Result<Vec<u8>> {
    let mut merged = Vec::with_capacity(old.len().max(new.len()));
    for (data, take_selected) in [(old, false), (new, true)] {
        let mut rest = data;
        while !rest.is_empty() {
            let start = rest;
            let (tag, kind) =
                decode_key(&mut rest).map_err(|e| RaftError::Storage(e.to_string()))?;
            skip_field(kind, tag, &mut rest, DecodeContext::default())
                .map_err(|e| RaftError::Storage(e.to_string()))?;
            if tags.contains(&tag) == take_selected {
                merged.extend_from_slice(&start[..start.len() - rest.len()]);
            }
        }
    }
    Ok(merged)
}
