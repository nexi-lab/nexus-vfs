use crate::raft::{RaftError, Result};
use prost::encoding::{decode_key, skip_field, DecodeContext};

fn next_field<'a>(rest: &mut &'a [u8]) -> Result<Option<(u32, &'a [u8])>> {
    if rest.is_empty() {
        return Ok(None);
    }
    let start = *rest;
    let (tag, kind) = decode_key(rest).map_err(|e| RaftError::Storage(e.to_string()))?;
    skip_field(kind, tag, rest, DecodeContext::default())
        .map_err(|e| RaftError::Storage(e.to_string()))?;
    Ok(Some((tag, &start[..start.len() - rest.len()])))
}

/// Overlay the singular fields present in a generated protobuf patch. Preserve
/// all other field occurrences verbatim and keep canonical inputs in tag order.
pub(crate) fn overlay_fields(old: &[u8], mut patch: &[u8]) -> Result<Vec<u8>> {
    let mut fields = Vec::new();
    while let Some(field) = next_field(&mut patch)? {
        fields.push(field);
    }
    let mut pending = fields.as_slice();
    let mut merged = Vec::with_capacity(old.len());
    let mut rest = old;
    while let Some((tag, bytes)) = next_field(&mut rest)? {
        while let Some((field, tail)) = pending.split_first() {
            if field.0 > tag {
                break;
            }
            merged.extend_from_slice(field.1);
            pending = tail;
        }
        if !fields.iter().any(|(changed, _)| *changed == tag) {
            merged.extend_from_slice(bytes);
        }
    }
    for (_, bytes) in pending {
        merged.extend_from_slice(bytes);
    }
    Ok(merged)
}

/// Rewrite only the selected protobuf fields, preserving every other encoded field.
pub(super) fn replace_fields(old: &[u8], new: &[u8], tags: &[u32]) -> Result<Vec<u8>> {
    let mut merged = Vec::with_capacity(old.len().max(new.len()));
    for (data, take_selected) in [(old, false), (new, true)] {
        let mut rest = data;
        while let Some((tag, bytes)) = next_field(&mut rest)? {
            if tags.contains(&tag) == take_selected {
                merged.extend_from_slice(bytes);
            }
        }
    }
    Ok(merged)
}
