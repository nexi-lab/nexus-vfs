//! Compatibility for byte logs and pre-stream mailboxes. A stream receiver
//! never opens these files. Keep the on-disk schema here so a reader and
//! an offline import agree on the meaning of a recorded position.
//!
//! The caller must keep the agent's receiver seat while using a cursor.
//! An expiring seat also needs a conditional register write to fence a
//! former owner. A cached send ID is only a hint after a successful commit.

use crate::{conversation_id, conversation_reader_path};
use contracts::{VersionToken, WriteOutcome};
use kernel::core::dispatch::{HookContext, HookOutcome, NativeInterceptHook};
use kernel::kernel::Kernel;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Weak};

/// An older client can win the seat after a stream receiver exits. Its
/// first missing register would mean offset zero, even after consumption.
/// Gate the register itself, including ordinary and versioned I/O, on the
/// server so this also covers clients released before migration. Require
/// a storage receipt on the same transcripts even for an older sender.
pub(super) struct LegacyGuard(pub Weak<Kernel>);

impl NativeInterceptHook for LegacyGuard {
    fn name(&self) -> &str {
        "a2a_legacy_register"
    }

    fn requires_stream_receipt(&self, path: &str, retention: u64) -> bool {
        retention == crate::DURABLE_TRANSCRIPT_RETENTION as u64
            && crate::addresses::is_pair_transcript(path)
    }

    fn on_pre(&self, ctx: &HookContext) -> Result<HookOutcome, String> {
        if !matches!(ctx, HookContext::Read(_) | HookContext::Write(_)) {
            return Ok(HookOutcome::Pass);
        }
        let Some(path) = crate::addresses::reader_transcript(ctx.path()) else {
            return Ok(HookOutcome::Pass);
        };
        // The normal permission gate has already run. Inspect local inode
        // policy only, without reading content or invoking the hook again.
        // A contact can be visible before its transcript. No legacy claim
        // is safe until the backing log is known.
        let kernel = self.0.upgrade().ok_or("receiver offline")?;
        let stat = kernel
            .stat_for_peer(&path, &ctx.identity().zone_id)
            .map_err(|_| "cannot verify legacy transcript storage")?;
        match stat {
            Some(row) if row.entry_type == kernel::meta_store::DT_REG => Ok(HookOutcome::Pass),
            Some(row) if row.stream_capacity.is_some_and(|n| n > 0) => Ok(HookOutcome::Pass),
            _ => Err("legacy reader requires a byte log or finite stream".into()),
        }
    }
}

/// Operations supplied by the same filesystem that holds the legacy log.
/// A missing path, an unavailable primitive and a failed read are distinct.
pub trait Storage {
    fn fenced_locks(&self) -> bool;
    fn read(&self, path: &str) -> io::Result<Vec<u8>>;
    fn write(&self, path: &str, bytes: &[u8]) -> io::Result<()>;
    fn write_atomic(&self, path: &str, bytes: &[u8]) -> io::Result<()>;
    fn read_versioned(&self, path: &str) -> io::Result<Option<(Vec<u8>, VersionToken)>>;
    fn write_if_version(
        &self,
        path: &str,
        expected: Option<&VersionToken>,
        bytes: &[u8],
    ) -> io::Result<WriteOutcome>;
    fn warn(&self, path: &str, error: &str);
}

/// What protects a reader's position from a holder that resumed after losing
/// its seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorGuarantee {
    /// The lock excludes a previous holder until it exits, so a plain store is
    /// already fenced.
    Fenced,
    /// Every write is conditional on this holder's last version.
    FencedCas,
    /// Neither: an expiring lease and no conditional write. Delivery is
    /// at-least-once, and a holder frozen past its lease may move the cursor
    /// back on resume.
    AtLeastOnce,
}

impl CursorGuarantee {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fenced => "fenced",
            Self::FencedCas => "fenced_cas",
            Self::AtLeastOnce => "at_least_once",
        }
    }
}

/// The historical wire format. A present register must say how far its
/// owner read. Treating a malformed object as offset zero can replay a log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReaderRegister {
    #[serde(default)]
    pub holder: String,
    pub read_offset: u64,
    #[serde(default, skip_serializing_if = "is_unfenced")]
    pub epoch: u64,
}

fn is_unfenced(epoch: &u64) -> bool {
    *epoch == 0
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Seen {
    pub(crate) ids: VecDeque<(String, String)>,
}

const MAX_RECENT_SENDS: usize = 512;

/// A pair viewed by one participant, under an optional local filesystem root.
pub struct Reader {
    path: String,
}

impl Reader {
    pub fn new(root: &str, actor: &str, peer: &str) -> Self {
        let relative = conversation_reader_path(&conversation_id(actor, peer), actor);
        Self {
            path: format!("{}{relative}", root.trim_end_matches('/')),
        }
    }

    /// Observe the stored position without acquiring or changing it.
    pub fn position<B: Storage + ?Sized>(&self, backend: &B) -> Result<Option<u64>, String> {
        let path = &self.path;
        match backend.read(path) {
            Ok(raw) => Ok(parse(path, &raw)?.map(|r| r.read_offset)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read reader register {path}: {e}")),
        }
    }

    /// Call only under the agent seat. A lost race never falls back to a
    /// plain write. A fresh claim always has a distinct durable identity.
    pub fn claim<B: Storage + ?Sized>(self, backend: Arc<B>) -> Result<Option<Cursor<B>>, String> {
        let fenced = backend.fenced_locks();
        let snapshot = if fenced {
            None
        } else {
            match backend.read_versioned(&self.path) {
                Ok(current) => Some(current),
                Err(e) if e.kind() == io::ErrorKind::Unsupported => None,
                Err(e) => return Err(format!("read reader register {}: {e}", self.path)),
            }
        };
        let holder = uuid::Uuid::new_v4().to_string();
        let Some(current) = snapshot else {
            let read_offset = self.position(backend.as_ref())?.unwrap_or(0);
            let register = ReaderRegister {
                holder,
                read_offset,
                epoch: 0,
            };
            let guarantee = if fenced {
                CursorGuarantee::Fenced
            } else {
                CursorGuarantee::AtLeastOnce
            };
            let cursor = Cursor {
                backend,
                path: self.path,
                register,
                token: None,
                guarantee,
                seen: None,
            };
            cursor.store_plain(&cursor.register)?;
            return Ok(Some(cursor));
        };
        let path = self.path;
        let (previous, expected) = match current {
            Some((raw, token)) => (parse(&path, &raw)?.unwrap_or_default(), Some(token)),
            None => (ReaderRegister::default(), None),
        };
        let epoch = previous
            .epoch
            .checked_add(1)
            .ok_or_else(|| format!("reader register {path}: claim epoch exhausted"))?;
        let register = ReaderRegister {
            holder,
            read_offset: previous.read_offset,
            epoch,
        };
        let token = match backend
            .write_if_version(&path, expected.as_ref(), &encode(&path, &register)?)
            .map_err(|e| format!("fence reader register {path}: {e}"))?
        {
            WriteOutcome::Committed(token) => token,
            WriteOutcome::Conflict { .. } => return Ok(None),
            WriteOutcome::Unknown => match read_back(backend.as_ref(), &path)? {
                Some((stored, token)) if stored == register => token,
                _ => return Ok(None),
            },
        };
        Ok(Some(Cursor {
            backend,
            path,
            register,
            token: Some(token),
            guarantee: CursorGuarantee::FencedCas,
            seen: None,
        }))
    }
}

/// Claimed legacy progress. The in-memory position changes only after a
/// successful replacement or an exact read-back of the requested state.
pub struct Cursor<B: Storage + ?Sized> {
    backend: Arc<B>,
    path: String,
    register: ReaderRegister,
    token: Option<VersionToken>,
    guarantee: CursorGuarantee,
    seen: Option<Seen>,
}

fn history_path(register: &str) -> String {
    format!("{register}.seen")
}

impl<B: Storage + ?Sized> Cursor<B> {
    pub fn holder(&self) -> &str {
        &self.register.holder
    }

    pub fn position(&self) -> u64 {
        self.register.read_offset
    }

    pub fn guarantee(&self) -> CursorGuarantee {
        self.guarantee
    }

    fn store_plain(&self, register: &ReaderRegister) -> Result<(), String> {
        let path = &self.path;
        self.backend
            .write_atomic(path, &encode(path, register)?)
            .map_err(|e| format!("write reader register {path}: {e}"))
    }

    fn replace(&mut self, register: &ReaderRegister) -> Result<(), String> {
        let Some(expected) = self.token.as_ref() else {
            return self.store_plain(register);
        };
        let path = &self.path;
        let fenced_out = || {
            format!(
                "reader {path} was fenced out by a newer holder; delivery remains unacknowledged"
            )
        };
        let token = match self
            .backend
            .write_if_version(path, Some(expected), &encode(path, register)?)
            .map_err(|e| format!("write reader register {path}: {e}"))?
        {
            WriteOutcome::Committed(token) => token,
            WriteOutcome::Conflict { .. } => return Err(fenced_out()),
            WriteOutcome::Unknown => match read_back(self.backend.as_ref(), path)? {
                Some((stored, token)) if stored == *register => token,
                Some((stored, _)) if !same_holder(&stored, register) => return Err(fenced_out()),
                _ => {
                    return Err(format!(
                        "reader register {path}: commit outcome unknown and not visible; \
                         delivery remains unacknowledged"
                    ))
                }
            },
        };
        self.token = Some(token);
        Ok(())
    }

    /// Only the old native tail tracks recent sends. Pull readers never
    /// need to open the optional history when advancing their position.
    pub fn delivered(&mut self, send: &(String, String)) -> bool {
        self.history().ids.contains(send)
    }

    fn history(&mut self) -> &mut Seen {
        self.seen.get_or_insert_with(|| {
            let path = history_path(&self.path);
            let loaded = match self.backend.read(&path) {
                Ok(raw) => serde_json::from_slice(&raw).map_err(io::Error::other),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Seen::default()),
                Err(e) => Err(e),
            };
            loaded.unwrap_or_else(|error| {
                self.backend.warn(&path, &error.to_string());
                Seen::default()
            })
        })
    }

    /// Never record a delivery whose position failed to commit. The
    /// historical auxiliary write is best effort. Its failure cannot undo
    /// a committed cursor or cause the caller to issue the same commit again.
    pub fn commit(
        &mut self,
        offset: u64,
        sends: impl IntoIterator<Item = (String, String)>,
    ) -> Result<(), String> {
        if offset < self.position() {
            return Err("reader position cannot move backwards".into());
        }
        let next = ReaderRegister {
            read_offset: offset,
            ..self.register.clone()
        };
        self.replace(&next)?;
        self.register = next;

        let mut changed = false;
        for send in sends {
            let ids = &mut self.history().ids;
            if !ids.contains(&send) {
                ids.push_back(send);
                changed = true;
            }
        }
        if changed {
            let seen = self.history();
            while seen.ids.len() > MAX_RECENT_SENDS {
                seen.ids.pop_front();
            }
            let bytes = serde_json::to_vec(seen).map_err(io::Error::other);
            let path = history_path(&self.path);
            if let Err(error) = bytes.and_then(|raw| self.backend.write(&path, &raw)) {
                self.backend.warn(&path, &error.to_string());
            }
        }
        Ok(())
    }
}

fn read_back<B: Storage + ?Sized>(
    backend: &B,
    path: &str,
) -> Result<Option<(ReaderRegister, VersionToken)>, String> {
    match backend
        .read_versioned(path)
        .map_err(|e| format!("re-read reader register {path}: {e}"))?
    {
        Some((raw, token)) => Ok(parse(path, &raw)?.map(|register| (register, token))),
        None => Ok(None),
    }
}

fn parse(path: &str, raw: &[u8]) -> Result<Option<ReaderRegister>, String> {
    if raw.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice(raw)
        .map(Some)
        .map_err(|e| format!("reader register {path}: {e}"))
}

fn encode(path: &str, register: &ReaderRegister) -> Result<Vec<u8>, String> {
    serde_json::to_vec(register).map_err(|e| format!("encode reader register {path}: {e}"))
}

fn same_holder(a: &ReaderRegister, b: &ReaderRegister) -> bool {
    a.holder == b.holder && a.epoch == b.epoch
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_clients_and_frozen_imports_share_one_format() {
        let reader = Reader::new("/local/", "a", "b");
        let cid = conversation_id("b", "a");
        assert_eq!(reader.path, format!("/local/conversations/{cid}/readers/a"));
        assert_eq!(history_path(&reader.path), format!("{}.seen", reader.path));
        for raw in [
            &br#"{"holder":"old","read_offset":41}"#[..],
            br#"{"holder":"old","read_offset":41,"epoch":12}"#,
        ] {
            let register = parse(&reader.path, raw).unwrap().unwrap();
            assert_eq!(register.read_offset, 41);
            assert_eq!(encode(&reader.path, &register).unwrap(), raw);
        }
        let old = br#"{"ids":[["b","one"],["b","two"]]}"#;
        let recent: Seen = serde_json::from_slice(old).unwrap();
        assert_eq!(serde_json::to_vec(&recent).unwrap(), old.as_slice());
        assert_eq!(recent.ids.len(), 2);
        for raw in [
            &br#"{}"#[..],
            br#"{"holder":"old"}"#,
            br#"{"read_offset":1,"read_offset":2}"#,
            br#"{"read_offset":5,"future":true}"#,
        ] {
            assert!(parse(&reader.path, raw).is_err());
        }
    }
}
