//! Interpret the leader's apply result at the file operation that produced it.
use crate::raft::{CommandResult, RaftError};
use bincode::Options;
use kernel::meta_store::MetaStoreError;
use serde::de::DeserializeOwned;

use super::super::metadata_error;

pub(super) fn provisional(
    response: Result<CommandResult, RaftError>,
) -> Result<CommandResult, MetaStoreError> {
    let result = match response {
        Ok(result) => result,
        Err(RaftError::CommittedNotVisible { result, .. }) => *result,
        Err(error) => return Err(MetaStoreError::NotCommitted(error.to_string())),
    };
    match result {
        CommandResult::Error(reason) => Err(MetaStoreError::NotCommitted(reason)),
        applied => Ok(applied),
    }
}

pub(in crate::zone_meta_store) fn decode<T: DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, MetaStoreError> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(bytes.len() as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)
        .map_err(|error| MetaStoreError::OutcomeUnknown(error.to_string()))
}

pub(in crate::zone_meta_store) fn namespace<T>(
    operation: &str,
    response: Result<CommandResult, RaftError>,
    decode: impl FnOnce(&[u8]) -> Result<T, MetaStoreError>,
    requires_local_visibility: impl FnOnce(&T) -> bool,
) -> Result<T, MetaStoreError> {
    let result = match &response {
        Ok(result) => result,
        Err(RaftError::CommittedNotVisible { result, .. }) => result.as_ref(),
        Err(error) => {
            let message = format!("{operation}: {error}");
            let fallback = match error {
                RaftError::NotSubmitted { .. }
                | RaftError::NotLeader { .. }
                | RaftError::ProposalRejected(_)
                | RaftError::ProposalSuperseded { .. }
                | RaftError::EntryTooLarge { .. }
                | RaftError::ChannelFull(_) => MetaStoreError::NotCommitted,
                _ => MetaStoreError::OutcomeUnknown,
            };
            return Err(metadata_error(error, message, fallback));
        }
    };
    let value = match result {
        CommandResult::Value(bytes) => decode(bytes)?,
        CommandResult::Error(reason) => return Err(MetaStoreError::IOError(reason.clone())),
        _ => {
            return Err(MetaStoreError::OutcomeUnknown(format!(
                "{operation}: missing apply result"
            )))
        }
    };
    match response {
        Err(error) if requires_local_visibility(&value) => Err(metadata_error(
            &error,
            format!("{operation}: {error}"),
            MetaStoreError::OutcomeUnknown,
        )),
        _ => Ok(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel::meta_store::{MetadataVisibility, VisibilityError};

    fn lagging(index: Option<u64>, result: CommandResult) -> RaftError {
        RaftError::CommittedNotVisible {
            index,
            applied: 13,
            result: Box::new(result),
        }
    }

    fn changed(response: Result<CommandResult, RaftError>) -> Result<Option<u8>, MetaStoreError> {
        namespace("mutation", response, decode, Option::is_some)
    }

    #[test]
    fn namespace_uses_the_typed_apply_result_before_reporting_lag() {
        let value = |v: Option<u8>| CommandResult::Value(bincode::serialize(&v).unwrap());
        assert_eq!(changed(Ok(value(Some(5)))).unwrap(), Some(5));
        for index in [Some(21), None] {
            assert!(matches!(
                changed(Err(lagging(index, value(Some(5))))),
                Err(MetaStoreError::Visibility(VisibilityError {
                    reason: MetadataVisibility::CommittedNotVisible { committed, applied: 13 }, ..
                })) if committed == index
            ));
            assert_eq!(changed(Err(lagging(index, value(None)))).unwrap(), None);
            assert!(matches!(
                changed(Err(lagging(index, CommandResult::Error("conflict".into())))),
                Err(MetaStoreError::IOError(reason)) if reason == "conflict"
            ));
        }
    }

    #[test]
    fn malformed_namespace_receipts_keep_the_outcome_unknown() {
        for delayed in [false, true] {
            for malformed in [
                CommandResult::Success,
                CommandResult::Value(Vec::new()),
                CommandResult::Value(vec![0, 0xff]),
            ] {
                let reply = if delayed {
                    Err(lagging(Some(21), malformed))
                } else {
                    Ok(malformed)
                };
                assert!(matches!(
                    changed(reply),
                    Err(MetaStoreError::OutcomeUnknown(_))
                ));
            }
        }
    }

    #[test]
    fn a_lost_reply_has_different_consequences_before_and_after_publication() {
        assert!(matches!(
            provisional(Err(RaftError::Timeout(5))),
            Err(MetaStoreError::NotCommitted(_))
        ));
        assert!(matches!(
            provisional(Err(lagging(Some(21), CommandResult::Value(4u64.to_be_bytes().into())))),
            Ok(CommandResult::Value(raw)) if raw == 4u64.to_be_bytes()
        ));
        for error in [
            RaftError::Transport("lost reply".into()),
            RaftError::Timeout(5),
            RaftError::ChannelClosed,
        ] {
            assert!(matches!(
                changed(Err(error)),
                Err(MetaStoreError::OutcomeUnknown(_))
            ));
        }
        assert!(matches!(
            changed(Err(RaftError::ProposalRejected("full".into()))),
            Err(MetaStoreError::NotCommitted(_))
        ));
    }
}
