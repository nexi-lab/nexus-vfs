//! Offline conversion of a complete, trusted ordinary-peer history.
//!
//! The caller must freeze both sides (including outboxes), verify the source
//! provenance and isolate the destination from other writers and consumers.
//! A local file with a self-reported sender cannot establish that provenance.
//! This code has no RPC or scheduler. Only read an isolated, frozen source.
//! Do not open the destination for service until the whole import succeeds.

use crate::addresses::valid_agent_segment;
use crate::{conversation_id, conversation_transcript_path, Receiver};
use kernel::kernel::conditional_content::ConditionalContentError;
use kernel::kernel::convenience::KernelConvenience;
use kernel::kernel::stream_delivery::ticket_tail;
use kernel::kernel::{Kernel, KernelError};
use std::collections::HashMap;

mod frozen;
pub use frozen::FrozenStream;

/// A complete log from offset zero. WAL positions count committed appends.
/// JSONL positions count source bytes, including CR and LF.
pub enum History<'a> {
    Wal {
        original_path: String,
        frames: &'a [&'a [u8]],
    },
    JsonLines(&'a [u8]),
}

/// Source artifacts from the named actor's side of this pair. None means
/// confirmed absence. Never substitute None for a failed read.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    pub actor: &'a str,
    pub register: Option<&'a [u8]>,
    pub seen: Option<&'a [u8]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Positions {
    pub frames: u64,
    /// Next WAL positions in the same order as the input readers.
    pub next: [u64; 2],
}

struct Record<'a> {
    writer: usize,
    bytes: &'a [u8],
    request: Vec<u8>,
}

/// An immutable conversion bound to the exact two names and source bytes.
/// Only this legacy boundary knows the old register and seen-set shapes.
pub struct Import<'a> {
    actors: [&'a str; 2],
    records: Vec<Record<'a>>,
    positions: Positions,
}

fn invalid(reason: &str) -> KernelError {
    KernelError::NotCommitted(reason.into())
}

fn old_position(reader: &Reader<'_>) -> Result<u64, KernelError> {
    match reader.register {
        None => Ok(0),
        Some(bytes) => serde_json::from_slice::<crate::legacy::ReaderRegister>(bytes)
            .map(|r| r.read_offset)
            .map_err(|_| invalid("invalid legacy reader register")),
    }
}

impl<'a> Import<'a> {
    /// Validate the entire input before acquiring leases or changing the WAL.
    /// Repeated sends collapse by writer and send ID, never by text alone.
    pub fn prepare(history: History<'a>, readers: [Reader<'a>; 2]) -> Result<Self, KernelError> {
        match history {
            History::Wal {
                original_path,
                frames,
            } => {
                let cid = conversation_id(readers[0].actor, readers[1].actor);
                if original_path != conversation_transcript_path(&cid) {
                    return Err(invalid("legacy WAL does not name this canonical pair"));
                }
                Self::from_records(readers, true, frames.iter().copied().zip(1..))
            }
            History::JsonLines(bytes) => {
                let mut end = 0;
                let lines = bytes.split_inclusive(|b| *b == b'\n').map(|line| {
                    end += line.len() as u64;
                    (line, end)
                });
                Self::from_records(readers, false, lines)
            }
        }
    }

    fn from_records(
        readers: [Reader<'a>; 2],
        framed: bool,
        records_in: impl Iterator<Item = (&'a [u8], u64)>,
    ) -> Result<Self, KernelError> {
        let actors = readers.map(|r| r.actor);
        if actors[0] == actors[1] || !actors.iter().all(|s| valid_agent_segment(s)) {
            return Err(invalid("expected two distinct peer identities"));
        }
        let source = [old_position(&readers[0])?, old_position(&readers[1])?];
        let mut next = source.map(|position| (position == 0).then_some(0));
        let mut records: Vec<Record<'a>> = Vec::new();
        let mut sends = HashMap::<(usize, String), usize>::new();
        for (record, end) in records_in {
            let bytes = if framed {
                record
            } else {
                let data = record
                    .strip_suffix(b"\n")
                    .ok_or_else(|| invalid("incomplete legacy JSONL line"))?;
                data.strip_suffix(b"\r").unwrap_or(data)
            };
            let (writer, env) = super::ordinary_record(actors, bytes).map_err(invalid)?;
            let recipient = 1 - writer;
            if let Some(id) = env.send_id.filter(|id| !id.is_empty()) {
                // A legacy export cannot prove the issuance bound. Even a
                // valid ticket would start receipt retirement mid-import.
                if ticket_tail(id.as_bytes())?.is_some() {
                    return Err(invalid("reserved stream ticket in legacy history"));
                }
                let request = id.as_bytes().to_vec();
                let prior = *sends.entry((writer, id)).or_insert(records.len());
                if prior == records.len() {
                    records.push(Record {
                        writer,
                        bytes,
                        request,
                    });
                } else if records[prior].bytes != bytes {
                    return Err(invalid("legacy send ID reused with different bytes"));
                }
            } else {
                // PeerRecord binds an ID-less delivery to its backend and position.
                // Do not turn an outstanding offer into a different delivery.
                if source[recipient] < end && (!framed || end != records.len() as u64 + 1) {
                    return Err(invalid("pending ID-less record would change identity"));
                }
                // 0xff cannot begin the UTF-8 bytes of a normal send ID.
                let mut request = vec![0xff, u8::from(framed)];
                request.extend_from_slice(&end.to_be_bytes());
                records.push(Record {
                    writer,
                    bytes,
                    request,
                });
            }
            for i in 0..2 {
                if source[i] == end {
                    next[i] = Some(records.len() as u64);
                }
            }
        }
        let [Some(a), Some(b)] = next else {
            return Err(invalid("legacy position is not a complete record boundary"));
        };
        let next = [a, b];
        for (i, reader) in readers.iter().enumerate() {
            if let Some(bytes) = reader.seen {
                let seen: crate::legacy::Seen = serde_json::from_slice(bytes)
                    .map_err(|_| invalid("invalid legacy seen history"))?;
                for (sender, id) in seen.ids {
                    if sender != actors[1 - i]
                        || !sends
                            .get(&(1 - i, id))
                            .is_some_and(|&offset| (offset as u64) < next[i])
                    {
                        return Err(invalid("seen ID not supported by consumed history"));
                    }
                }
            }
        }
        let positions = Positions {
            frames: records.len() as u64,
            next,
        };
        Ok(Self {
            actors,
            records,
            positions,
        })
    }

    pub fn positions(&self) -> Positions {
        self.positions
    }

    // An intact WAL can outlive one of its indexes. Check both ordinary
    // receiver views without trusting a link to select the transcript.
    fn check_discovery(&self, seats: [&Receiver<'_>; 2]) -> Result<(), KernelError> {
        for (i, seat) in seats.iter().enumerate() {
            let peer = self.actors[1 - i];
            if !seat.peers(&[], 0)?.iter().any(|name| name == peer) {
                return Err(invalid("destination peer is not discoverable"));
            }
        }
        Ok(())
    }

    /// Replay into a provisioned, offline WAL using the two authenticated
    /// receivers in the same order as the input readers. No public request
    /// accepts a start offset. Each advance spends a fresh VFS read proof.
    ///
    /// On any error leave the destination isolated. It may contain a committed
    /// prefix. Rerunning with the same frozen inputs checks that prefix first.
    pub fn restore(&self, seats: [&Receiver<'_>; 2]) -> Result<Positions, KernelError> {
        let kernel = seats[0].kernel;
        if !std::ptr::eq(kernel, seats[1].kernel)
            || seats[0].ctx.zone_id != seats[1].ctx.zone_id
            || seats.iter().enumerate().any(|(i, s)| {
                s.actor != self.actors[i] || super::authenticated_agent(s.ctx) != Some(s.actor)
            })
        {
            return Err(invalid("wrong destination receiver identities"));
        }
        self.check_discovery(seats)?;
        let path = conversation_transcript_path(&conversation_id(self.actors[0], self.actors[1]));
        let position =
            |i: usize| kernel.stream_consumer_position(&path, seats[i].ctx, &seats[i].lease);
        let current = [position(0)?, position(1)?];
        if current
            .iter()
            .zip(self.positions.next)
            .any(|(have, wanted)| *have > wanted)
        {
            return Err(invalid("destination already consumed beyond the snapshot"));
        }

        // A matching prefix of raw bytes is insufficient. An unkeyed or
        // differently attributed write could be appended again on outbox retry.
        let prefix = self.verify_prefix(kernel, &path, seats)?;
        // A later syscall can be definitely refused even though an earlier
        // one already committed. Never report a clean refusal for the batch.
        let mut changed = false;
        let mut apply = || {
            for (i, record) in self.records.iter().enumerate().skip(prefix) {
                let offset = kernel
                    .write_stream_once(
                        &path,
                        seats[record.writer].ctx,
                        record.bytes,
                        &record.request,
                    )
                    .map_err(|error| match error {
                        ConditionalContentError::Unsupported => invalid("keyed append unsupported"),
                        ConditionalContentError::Failed(error) => error,
                        ConditionalContentError::Unknown(why) => KernelError::OutcomeUnknown(why),
                    })?;
                changed = true;
                if offset != i as u64 {
                    return Err(KernelError::OutcomeUnknown(
                        "unexpected restore append position".into(),
                    ));
                }
            }
            if prefix != self.records.len()
                && self.verify_prefix(kernel, &path, seats)? != self.records.len()
            {
                return Err(KernelError::OutcomeUnknown(
                    "incomplete restore readback".into(),
                ));
            }
            for (i, seat) in seats.iter().enumerate() {
                for offset in current[i]..self.positions.next[i] {
                    let frame = seat
                        .next(self.actors[1 - i], 0)?
                        .ok_or_else(|| invalid("missing consumed frame"))?;
                    if frame.offset() != offset
                        || frame.data() != self.records[offset as usize].bytes
                    {
                        return Err(invalid("unexpected frame during restore"));
                    }
                    frame.commit()?;
                    changed = true;
                }
            }
            // Verify the handoff only after both advances. A read proof is
            // deliberately dropped here. The host still owns consumption.
            self.check_discovery(seats)?;
            for (i, seat) in seats.iter().enumerate() {
                let next = self.positions.next[i];
                let expected = self.records.get(next as usize).map(|record| record.bytes);
                let (at, frame) = seat.next_with_position(self.actors[1 - i], 0)?;
                if at != next || frame.as_ref().map(|f| f.data()) != expected {
                    return Err(KernelError::OutcomeUnknown(
                        "restore progress or next frame not confirmed".into(),
                    ));
                }
            }
            Ok(self.positions)
        };
        let result = apply();
        match result {
            Err(error) if changed => Err(KernelError::OutcomeUnknown(format!(
                "partial import, reconcile the frozen source before activation: {error}"
            ))),
            other => other,
        }
    }

    fn verify_prefix(
        &self,
        kernel: &Kernel,
        path: &str,
        seats: [&Receiver<'_>; 2],
    ) -> Result<usize, KernelError> {
        let mut prefix = 0;
        for (i, record) in self.records.iter().enumerate() {
            let ctx = seats[record.writer].ctx;
            let receipt = kernel.stream_append_offset(path, ctx, &record.request)?;
            let data = kernel.sys_stream_read_at(path, i, 0, ctx)?;
            match (receipt, data) {
                (Some(offset), Some((bytes, next)))
                    if prefix == i
                        && offset == i as u64
                        && next == i + 1
                        && bytes == record.bytes =>
                {
                    prefix += 1
                }
                (None, None) => {}
                _ => return Err(invalid("destination is not the exact keyed prefix")),
            }
        }
        if kernel
            .sys_stream_read_at(path, self.records.len(), 0, seats[0].ctx)?
            .is_some()
        {
            return Err(invalid("destination has unexpected trailing records"));
        }
        Ok(prefix)
    }
}
