//! Metadata visibility details carried by VFS error responses.

use serde_json::{json, Value};

pub const GRPC_TRAILER: &str = "nexus-visibility-bin";

/// Why a metadata operation could not observe the required revision locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataVisibility {
    /// The read deadline expired before the authority could supply a current view.
    ReadBarrierTimeout,
    ReplicaBehind {
        required: u64,
        applied: u64,
    },
    /// A covering commit index is optional when talking to an older authority.
    CommittedNotVisible {
        committed: Option<u64>,
        applied: u64,
    },
}

impl MetadataVisibility {
    /// Both transport forms carry the same JSON object. Decimal strings keep the full Raft index.
    pub fn wire_data(self) -> Value {
        match self {
            Self::ReadBarrierTimeout => json!({"reason": "ReadBarrierTimeout"}),
            Self::ReplicaBehind { required, applied } => json!({
                "reason": "ReplicaBehind",
                "required_index": required.to_string(),
                "applied_index": applied.to_string(),
            }),
            Self::CommittedNotVisible { committed, applied } => {
                let mut data =
                    json!({"reason":"CommittedNotVisible", "applied_index":applied.to_string()});
                if let Some(index) = committed {
                    data["committed_index"] = json!(index.to_string());
                }
                data
            }
        }
    }

    /// A missing, unknown or malformed receipt leaves the enclosing error in effect.
    pub fn from_wire_data(data: &Value) -> Option<Self> {
        let index = |field: &Value| {
            let text = field.as_str()?;
            match text.as_bytes() {
                b"0" => Some(0),
                [b'1'..=b'9', ..] => text.parse::<u64>().ok(),
                _ => None,
            }
        };
        match data.get("reason")?.as_str()? {
            "ReadBarrierTimeout" => Some(Self::ReadBarrierTimeout),
            "ReplicaBehind" => Some(Self::ReplicaBehind {
                required: index(data.get("required_index")?)?,
                applied: index(data.get("applied_index")?)?,
            }),
            "CommittedNotVisible" => Some(Self::CommittedNotVisible {
                committed: match data.get("committed_index") {
                    Some(value) => Some(index(value)?),
                    None => None,
                },
                applied: index(data.get("applied_index")?)?,
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visibility_receipts_preserve_full_indices_and_older_authorities() {
        for receipt in [
            MetadataVisibility::ReadBarrierTimeout,
            MetadataVisibility::ReplicaBehind {
                required: u64::MAX,
                applied: 0,
            },
            MetadataVisibility::CommittedNotVisible {
                committed: Some(u64::MAX),
                applied: u64::MAX - 1,
            },
            MetadataVisibility::CommittedNotVisible {
                committed: None,
                applied: 17,
            },
        ] {
            assert_eq!(
                MetadataVisibility::from_wire_data(&receipt.wire_data()),
                Some(receipt)
            );
        }
    }

    #[test]
    fn malformed_evidence_preserves_the_generic_failure() {
        for value in [
            json!(null),
            json!(9),
            json!("09"),
            json!("+9"),
            json!("-9"),
            json!(""),
            json!("18446744073709551616"),
        ] {
            let data =
                json!({"reason":"CommittedNotVisible","applied_index":"7","committed_index":value});
            assert_eq!(MetadataVisibility::from_wire_data(&data), None);
        }
        assert_eq!(
            MetadataVisibility::from_wire_data(
                &json!({"reason":"ReplicaBehind","applied_index":"2"})
            ),
            None
        );
        assert_eq!(
            MetadataVisibility::from_wire_data(&json!({"reason":"Other"})),
            None
        );
    }
}
