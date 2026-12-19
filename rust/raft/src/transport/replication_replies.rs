//! Raft replication responses carried back on a leader's authenticated Step RPC.
use super::transport_loop::SendFailure;
use crate::raft::RaftMessageProtocol;
use protobuf::Message as _;
use raft::eraftpb::MessageType;

#[derive(Debug)]
pub(super) struct ReplicationReplies {
    pub(super) protocol: RaftMessageProtocol,
    pub(super) messages: Vec<raft::eraftpb::Message>,
}

pub(super) fn decode(
    request: &raft::eraftpb::Message,
    peer: u64,
    protocol: RaftMessageProtocol,
    replies: Vec<Vec<u8>>,
) -> Result<Option<ReplicationReplies>, SendFailure> {
    if replies.is_empty() {
        return Ok(None);
    }
    let invalid = || SendFailure::Refused("invalid reply to Raft replication request".into());
    if replies.len() > 2
        || peer != request.to
        || request.term == 0
        || !matches!(
            request.get_msg_type(),
            MessageType::MsgAppend | MessageType::MsgHeartbeat
        )
    {
        return Err(invalid());
    }
    let mut messages = Vec::with_capacity(replies.len());
    for bytes in replies {
        let reply = raft::eraftpb::Message::parse_from_bytes(&bytes).map_err(|_| invalid())?;
        if reply.from != request.to
            || reply.to != request.from
            || reply.term != request.term
            || !matches!(
                reply.get_msg_type(),
                MessageType::MsgAppendResponse | MessageType::MsgHeartbeatResponse
            )
            || reply.has_snapshot()
            || !reply.entries.is_empty()
            || reply.commit_term != 0
            || reply.priority != 0
            || reply.deprecated_priority != 0
            || reply.unknown_fields.iter().next().is_some()
            || (reply.get_msg_type() == MessageType::MsgHeartbeatResponse
                && (reply.reject
                    || reply.index != 0
                    || reply.reject_hint != 0
                    || reply.log_term != 0
                    || reply.request_snapshot != 0))
            || (reply.get_msg_type() == MessageType::MsgAppendResponse && !reply.context.is_empty())
            || messages
                .iter()
                .any(|other: &raft::eraftpb::Message| other.get_msg_type() == reply.get_msg_type())
        {
            return Err(invalid());
        }
        messages.push(reply);
    }
    Ok(Some(ReplicationReplies { protocol, messages }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::proto::nexus::raft::StepMessageResponse;
    use raft::eraftpb::{Entry, Message};

    fn message(kind: MessageType, from: u64, to: u64) -> Message {
        let mut m = Message {
            from,
            to,
            term: 7,
            ..Default::default()
        };
        m.set_msg_type(kind);
        m
    }

    #[test]
    fn replication_replies_are_scoped_to_the_exchange() {
        let request = message(MessageType::MsgAppend, 42, 43);
        let reply = message(MessageType::MsgAppendResponse, 43, 42);
        let decode_for = |request: &Message, peer, reply: &Message| {
            decode(
                request,
                peer,
                RaftMessageProtocol::Legacy,
                vec![reply.write_to_bytes().unwrap()],
            )
        };
        assert_eq!(
            decode_for(&request, 43, &reply).unwrap().unwrap().messages,
            std::slice::from_ref(&reply)
        );
        assert!(decode_for(&request, 41, &reply).is_err());
        assert!(decode_for(
            &request,
            43,
            &Message {
                term: 6,
                ..reply.clone()
            }
        )
        .is_err());
        assert!(decode_for(
            &request,
            43,
            &Message {
                from: 41,
                ..reply.clone()
            }
        )
        .is_err());
        assert!(decode_for(
            &request,
            43,
            &Message {
                to: 41,
                ..reply.clone()
            }
        )
        .is_err());
        assert!(decode_for(&message(MessageType::MsgRequestVote, 42, 43), 43, &reply).is_err());
        assert!(decode_for(&request, 43, &message(MessageType::MsgPropose, 43, 42)).is_err());
        let duplicate = vec![reply.write_to_bytes().unwrap(); 2];
        assert!(decode(&request, 43, RaftMessageProtocol::Legacy, duplicate).is_err());
        let mut with_entry = reply;
        with_entry.mut_entries().push(Entry::default());
        assert!(decode_for(&request, 43, &with_entry).is_err());
    }

    #[test]
    fn replication_replies_preserve_older_step_responses_in_both_directions() {
        use prost::Message as ProstMessage;
        #[derive(Clone, PartialEq, prost::Message)]
        struct OldStep {
            #[prost(bool, tag = "1")]
            success: bool,
            #[prost(string, optional, tag = "2")]
            error: Option<String>,
        }
        let baseline = OldStep {
            success: true,
            error: None,
        };
        let updated = StepMessageResponse::decode(baseline.encode_to_vec().as_slice()).unwrap();
        assert!(updated.success);
        assert!(updated.replication_replies.is_empty());
        let response = StepMessageResponse {
            replication_replies: vec![vec![8, 4]],
            ..updated
        };
        assert_eq!(
            OldStep::decode(response.encode_to_vec().as_slice()).unwrap(),
            baseline
        );
    }
}
