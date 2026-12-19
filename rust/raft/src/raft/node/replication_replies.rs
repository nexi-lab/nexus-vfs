use super::{Message, RaftMessageProtocol, Result, StateMachine, ZoneConsensusDriver};
use raft::eraftpb::MessageType::{MsgAppend, MsgHeartbeat};
#[cfg(all(feature = "grpc", has_protos))]
use raft::eraftpb::MessageType::{MsgAppendResponse, MsgHeartbeatResponse};

impl<S: StateMachine + 'static> ZoneConsensusDriver<S> {
    /// A follower can have applied a prefix that predates its leader's
    /// admission. Retain only replication replies already emitted by advance.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn hold_replication_reply(&mut self, reply: &mut Message) -> bool {
        let kind = reply.get_msg_type();
        if !matches!(kind, MsgAppendResponse | MsgHeartbeatResponse)
            || reply.from != self.config.id
            || !self.follows(reply.to, reply.term)
        {
            return false;
        }
        let pending = &mut self.pending_replication_replies;
        pending.retain(|m| m.to == reply.to && m.term == reply.term);
        if let Some(previous) = pending.iter_mut().find(|m| m.get_msg_type() == kind) {
            // A periodic empty heartbeat must not displace a queued ReadIndex acknowledgement.
            if kind != MsgHeartbeatResponse
                || previous.context.is_empty()
                || !reply.context.is_empty()
            {
                *previous = std::mem::take(reply);
            }
        } else {
            pending.push(std::mem::take(reply));
        }
        true
    }

    fn follows(&self, leader: u64, term: u64) -> bool {
        let raft = &self.raw_node.raft;
        leader != 0
            && raft.state == raft::StateRole::Follower
            && raft.leader_id == leader
            && term != 0
            && raft.term == term
    }

    pub(super) fn step_with_replies(
        &mut self,
        request: Message,
        protocol: RaftMessageProtocol,
    ) -> Result<Vec<Message>> {
        let leader = request.from;
        let term = request.term;
        let replication = matches!(request.get_msg_type(), MsgAppend | MsgHeartbeat)
            && request.to == self.config.id;
        self.step_message(request, protocol)?;
        if replication && !self.pending_replication_replies.is_empty() && self.follows(leader, term)
        {
            let mut replies = std::mem::take(&mut self.pending_replication_replies);
            replies.retain(|m| m.to == leader && m.term == term);
            return Ok(replies);
        }
        Ok(Vec::new())
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn accept_replication_reply(
        &mut self,
        reply: Message,
        protocol: RaftMessageProtocol,
    ) {
        // The call can outlive leadership, a reader transition or peer removal.
        if self.installing_snapshot.is_none()
            && self.is_leader()
            && self.raw_node.raft.term == reply.term
            && self.raw_node.raft.prs().get(reply.from).is_some()
            && self.admit_raft_protocol(protocol).is_ok()
        {
            if let Err(error) = self.raw_node.step(reply) {
                tracing::debug!(%error, "Raft declined replication reply");
            }
        }
    }
}
