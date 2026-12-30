//! Opaque revision and write outcomes at a client filesystem boundary.
//! These describe the result available to the caller, including an
//! uncertain reply after a conditional write has left the process.

/// What the storage returned for one committed version of a path. Opaque:
/// callers compare tokens for equality and hand them back, never interpret
/// them as a content generation or a metadata version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionToken(pub Vec<u8>);

/// The result of a conditional content replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The write is visible, and this is the new version.
    Committed(VersionToken),
    /// The path was not at the expected version; nothing visible changed.
    /// `current` is `None` when the path does not exist.
    Conflict { current: Option<VersionToken> },
    /// The request went out but whether it committed is not known.
    Unknown,
}
