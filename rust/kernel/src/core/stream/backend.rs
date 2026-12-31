//! StreamBackend pillar — uniform interface for DT_STREAM IPC backends.
//!
//! In-memory reference impl `MemoryStreamBackend` lives in
//! `crate::stream`; SHM, stdio, WAL, and remote variants live in
//! sibling files.

use std::sync::Arc;

use crate::meta_store::{MetaStore, MetaStoreError};

#[derive(Debug)]
pub enum StreamError {
    ReceiptExpired,
    MetadataVisibility(crate::meta_store::VisibilityError),
    Closed(&'static str),
    Full(usize, usize),
    Empty,
    ClosedEmpty,
    Oversized(usize, usize),
    InvalidOffset(usize, usize),
    /// Read below the retention floor: the requested offset was dropped by
    /// trimming. `(earliest, requested)` — Kafka OffsetOutOfRange. The reader
    /// should reset to `earliest`.
    Truncated(usize, usize),
    /// Stored stream content could not be read. Keep storage, integrity, and
    /// peer-fetch failures distinct from an empty or closed stream so a drain
    /// cannot report a partial transcript as a successful complete read.
    ReadFailed(String),
    /// An append to a REPLICATING backend was refused: nothing was appended,
    /// so a retry is safe. The reason travels as the backend wrote it.
    ///
    /// Distinct from `Closed`, which it used to be reported as. The stream is
    /// alive and will take the next append; confirmation failed for THIS one.
    /// A client told the stream is closed stops tailing a mailbox that is
    /// perfectly healthy.
    ///
    /// Every failure used to arrive as one canned sentence guessing "no
    /// reachable leader?", which no client could check and which sent an
    /// investigation down the wrong path (nexi-lab/nexus-vfs#344).
    NotReplicated(String),
    /// An append to a REPLICATING backend was sent and no answer came back:
    /// the entry may have committed, so a blind retry may append it twice. A
    /// caller that must not duplicate it reads the tail before retrying; an
    /// absent read alone is not proof an in-flight proposal cannot commit.
    ///
    /// Split from `NotReplicated`, which once stood for both. The raft layer
    /// knew the difference (`RaftError::proposal_outcome_unknown`), but the
    /// metastore flattened it to text, so a timed-out append that went on to
    /// commit was reported as "did not commit" and resent.
    OutcomeUnknown(String),
}

/// Borrow the same WAL binding for a single receipt or a grouped watch.
pub struct ConsumerLog<'a> {
    pub(crate) store: &'a Arc<dyn MetaStore>,
    pub(crate) prefix: &'a str,
}

impl ConsumerLog<'_> {
    pub(crate) fn shares_store(&self, other: &Self) -> bool {
        // Separate zone wrappers can refer to the same state machine.
        Arc::ptr_eq(self.store, other.store)
            || self
                .store
                .coherence_key()
                .is_some_and(|key| other.store.coherence_key() == Some(key))
    }
}

/// Uniform interface for stream backends (memory, shared memory, future gRPC).
///
/// Enables `DashMap<String, Arc<dyn StreamBackend>>` in StreamManager for
/// heterogeneous backend dispatch.
pub trait StreamBackend: Send + Sync {
    fn push(&self, data: &[u8]) -> Result<usize, StreamError>;
    /// Configured byte retention for a WAL, independent of its live tail.
    /// Zero retains history. Other kinds of stream have no WAL policy.
    fn wal_retention(&self) -> Option<u64> {
        None
    }

    fn append_offset(
        &self,
        _request: [u8; 32],
    ) -> Result<Option<u64>, crate::meta_store::MetaStoreError> {
        Err(crate::meta_store::MetaStoreError::NotCommitted(
            "append receipts require a durable stream".into(),
        ))
    }

    /// Only a persistent backend may advertise resumable consumption.
    fn consumer_log(&self) -> Result<ConsumerLog<'_>, MetaStoreError> {
        Err(MetaStoreError::NotCommitted(
            "consumption requires a durable stream".into(),
        ))
    }

    fn progress(
        &self,
        lease: &crate::kernel::stream_delivery::StreamLease,
        expected: Option<u64>,
    ) -> Result<u64, MetaStoreError> {
        let log = self.consumer_log()?;
        log.store.stream_progress(log.prefix, lease, expected)
    }

    /// Backends without atomic request receipts must refuse a keyed frame.
    fn push_frame(
        &self,
        data: &[u8],
        request: Option<crate::meta_store::StreamRequest>,
    ) -> Result<crate::meta_store::StreamAppend, StreamError> {
        if request.is_some() {
            return Err(StreamError::NotReplicated(
                "idempotency requires a durable stream".into(),
            ));
        }
        self.push(data)
            .map(|offset| crate::meta_store::StreamAppend::fresh(offset as u64))
    }
    fn read_at(&self, offset: usize) -> Result<(Vec<u8>, usize), StreamError>;
    fn read_batch(&self, offset: usize, count: usize)
        -> Result<(Vec<Vec<u8>>, usize), StreamError>;
    fn close(&self);
    fn is_closed(&self) -> bool;
    fn tail_offset(&self) -> usize;
    fn msg_count(&self) -> usize;

    /// Lowest offset still readable — the retention floor. `0` for backends
    /// without retention (the default). A full scan (`collect_all`) starts here
    /// so a trimmed stream is read from its earliest surviving frame rather than
    /// from a dropped offset. Only the WAL backend with a cold tier overrides it.
    fn earliest_offset(&self) -> usize {
        0
    }

    /// Unix-ms timestamp of the most recent successful append; `None` when
    /// the stream has never been appended to, or when the backend does not
    /// track wall-clock time on push (some read-only or forwarding backends).
    /// Used by `sys_stat` to surface a stream's `modified_at_ms` field —
    /// same POSIX `st_mtime` semantic as regular files, since the metastore
    /// entry's `modified_at_ms` is not maintained for streams (writes short-
    /// circuit into the stream buffer and never touch the metastore row).
    /// Consumers include search-plugin recency scoring, audit-tier
    /// staleness checks, and cross-agent mailbox catch-up freshness gates.
    ///
    /// # Empty-append semantics
    ///
    /// `push(&[])` is a no-op — the tail does not advance, no bytes commit,
    /// and `last_append_ms` does NOT update.  Matches POSIX `st_mtime`:
    /// `write(fd, "", 0)` does not modify a file.  A caller that wants the
    /// stamp to move on every push regardless of payload can wrap the call
    /// in `if !data.is_empty()` at their layer + stamp their own clock;
    /// nothing in this trait forces the semantic.
    fn last_append_ms(&self) -> Option<i64> {
        None
    }
}
