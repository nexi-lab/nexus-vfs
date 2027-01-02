//! The peer wire format shared by senders, admission, import and delivery.
//! Only the receiving host knows how to present a message to its user.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Scheduling intent. Neither variant can cancel an operation or grant consent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerDeliveryMode {
    #[default]
    Steer,
    Queue,
}

impl PeerDeliveryMode {
    #[must_use]
    pub const fn is_steer(&self) -> bool {
        matches!(self, Self::Steer)
    }
}

/// Full peer envelope. Keep field order and omissions stable. Existing clients
/// use these serialized bytes to identify a delivery across reconnects.
///
/// Historical labels remain readable on older logs. Decoding alone neither
/// authorizes a sender nor admits the record to a durable peer transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEnvelope {
    #[serde(default, skip_serializing_if = "PeerDeliveryMode::is_steer")]
    pub delivery: PeerDeliveryMode,
    /// Only the substrate's stamp authenticates this field.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Sender's Unix seconds. Zero means unstamped. Equal timestamps do
    /// not establish that two records are the same logical send.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub timestamp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// Correlation field for historical requests and responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// One writer's logical send. Retries keep this identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_id: Option<String>,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl PeerEnvelope {
    /// Encode a new message. Replay and import retain the original bytes,
    /// including extensions unknown to this reader.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("peer envelope serializes")
    }

    /// Decode the known fields of one JSON object.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        // Serde can deserialize a struct from a positional array. The
        // stamping hook only processes objects with named fields.
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }
}

/// Host receipt identity derived from the stored message and its provenance.
/// A record is data. Only the issuing receiver can commit its interval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    envelope: PeerEnvelope,
    delivery_id: String,
}

impl PeerRecord {
    /// Old streams can pack several lines into one committed frame. Their
    /// identities include the frame's exclusive end and the line's byte start.
    #[must_use]
    pub fn stream(envelope: PeerEnvelope, path: &str, end: u64, within: u64) -> Self {
        Self::new(envelope, path, true, end, within)
    }

    /// Byte log reads can regroup lines across calls. Use the absolute start.
    #[must_use]
    pub fn json_line(envelope: PeerEnvelope, path: &str, start: u64) -> Self {
        Self::new(envelope, path, false, start, 0)
    }

    fn new(envelope: PeerEnvelope, path: &str, framed: bool, position: u64, within: u64) -> Self {
        let mut hash = Sha256::new();
        if envelope.send_id.as_deref().is_none_or(str::is_empty) {
            // Two identical ID-less sends at different positions are distinct.
            // Preserve the original receipt domain and big-endian layout.
            hash.update(b"scode-mailbox-record-v1\0");
            hash.update((path.len() as u64).to_be_bytes());
            hash.update(path.as_bytes());
            hash.update([u8::from(framed)]);
            hash.update(position.to_be_bytes());
            hash.update(within.to_be_bytes());
        }
        // Existing host receipts bind the known fields in canonical order.
        // The original wire bytes remain authoritative for storage and retry.
        hash.update(envelope.to_bytes());
        Self {
            envelope,
            delivery_id: format!("{:x}", hash.finalize()),
        }
    }

    #[must_use]
    pub fn envelope(&self) -> &PeerEnvelope {
        &self.envelope
    }

    #[must_use]
    pub fn into_envelope(self) -> PeerEnvelope {
        self.envelope
    }

    #[must_use]
    pub fn delivery_id(&self) -> &str {
        &self.delivery_id
    }
}
