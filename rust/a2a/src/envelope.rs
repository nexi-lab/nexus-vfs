//! The peer wire format shared by senders, admission, import and delivery.
//! Only the receiving host knows how to present a message to its user.

use serde::{Deserialize, Serialize};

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
