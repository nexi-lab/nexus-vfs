//! Read-only legacy input. A frozen source and the independently recorded
//! tail are preconditions, not results of sampling a live mailbox.

use super::{invalid, Import, Reader};
use crate::legacy::history_path;
use crate::receiver::authenticated_agent;
use crate::{conversation_id, conversation_reader_path, conversation_transcript_path};
use kernel::kernel::convenience::KernelConvenience;
use kernel::kernel::{Kernel, KernelError, OperationContext, PreparedStat, StatResult};
use kernel::meta_store::{DT_REG, DT_STREAM};

#[derive(PartialEq, Eq)]
struct Side {
    actor: String,
    register: Option<Vec<u8>>,
    seen: Option<Vec<u8>>,
}

impl Side {
    fn reader(&self) -> Reader<'_> {
        Reader {
            actor: &self.actor,
            register: self.register.as_deref(),
            seen: self.seen.as_deref(),
        }
    }
}

/// One complete, finite-retention pair on a frozen legacy VFS. Owning the
/// bytes lets the caller close that store before opening the destination.
pub struct FrozenStream {
    sides: [Side; 2],
    frames: Vec<(Vec<u8>, usize)>,
}

impl FrozenStream {
    /// The operator must first verify the provenance of the original writes,
    /// stop writers and readers, and record the exact tail. These checks can
    /// detect drift but cannot freeze a live source or authenticate old bytes.
    /// Pass each reader's own context. No claim or write is made here.
    pub fn capture(
        kernel: &Kernel,
        readers: [&OperationContext; 2],
        expected_tail: usize,
    ) -> Result<Self, KernelError> {
        let [Some(a), Some(b)] = readers.map(authenticated_agent) else {
            return Err(invalid("legacy capture requires authenticated readers"));
        };
        if a == b || readers[0].zone_id != readers[1].zone_id {
            return Err(invalid("expected distinct peers in one source zone"));
        }
        let cid = conversation_id(a, b);
        let path = conversation_transcript_path(&cid);
        let inspect = |ctx: &OperationContext, actor: &str| {
            let log = observed(kernel, ctx, &path)?.ok_or_else(|| invalid("missing source log"))?;
            if log.entry_type != DT_STREAM
                || log.stream_capacity.unwrap_or(0) == 0
                || log.size != expected_tail as u64
            {
                return Err(invalid("wrong legacy stream or frozen tail"));
            }
            let register = conversation_reader_path(&cid, actor);
            Ok(Side {
                actor: actor.to_owned(),
                register: optional_file(kernel, ctx, &register)?,
                seen: optional_file(kernel, ctx, &history_path(&register))?,
            })
        };
        let snapshot = || {
            let left = inspect(readers[0], a)?;
            let right = inspect(readers[1], b)?;
            Ok::<_, KernelError>([left, right])
        };
        let sides = snapshot()?;
        let mut frames = Vec::new();
        // Use the actual read boundaries. WALs count records. A legacy
        // in-memory stream counts bytes, including its framing overhead.
        let mut offset = 0;
        while offset < expected_tail {
            let (bytes, next) = kernel
                .sys_stream_read_at(&path, offset, 0, readers[0])?
                .ok_or_else(|| invalid("missing frame in frozen source"))?;
            if next <= offset || next > expected_tail {
                return Err(invalid("non-contiguous frozen source"));
            }
            frames.push((bytes, next));
            offset = next;
        }
        if kernel
            .sys_stream_read_at(&path, expected_tail, 0, readers[0])?
            .is_some()
            || snapshot()? != sides
        {
            return Err(invalid("legacy source changed during capture"));
        }
        Ok(Self { sides, frames })
    }

    /// Apply the same checks as a supplied WAL export, borrowing the captured
    /// frame bytes without a second copy.
    pub fn prepare(&self) -> Result<Import<'_>, KernelError> {
        Import::from_records(
            [self.sides[0].reader(), self.sides[1].reader()],
            true,
            self.frames
                .iter()
                .map(|(bytes, end)| (bytes.as_slice(), *end as u64)),
        )
    }
}

fn observed(
    kernel: &Kernel,
    ctx: &OperationContext,
    path: &str,
) -> Result<Option<StatResult>, KernelError> {
    match kernel.prepare_shared_stats(&[path.to_owned()], ctx)?.pop() {
        Some(PreparedStat::Observed(stat)) => Ok(stat),
        _ => Err(invalid("legacy source is not locally resolved")),
    }
}

fn optional_file(
    kernel: &Kernel,
    ctx: &OperationContext,
    path: &str,
) -> Result<Option<Vec<u8>>, KernelError> {
    let Some(stat) = observed(kernel, ctx, path)? else {
        return Ok(None);
    };
    if stat.entry_type != DT_REG {
        return Err(invalid("legacy reader evidence must be a regular file"));
    }
    let read = kernel.read(path, ctx, 0, 0)?;
    match read.data {
        Some(bytes) if read.entry_type == DT_REG && bytes.len() as u64 == stat.size => {
            Ok(Some(bytes))
        }
        _ => Err(invalid("incomplete legacy reader evidence")),
    }
}
