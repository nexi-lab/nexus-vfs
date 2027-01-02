//! A2A addressing — where agents and conversations LIVE in the VFS.
//!
//! This is the address SSOT: every path an A2A participant reads or writes is
//! composed here, so a host never hand-builds one and two call sites cannot
//! spell the same location differently. It also carries the stream contract a
//! message log is provisioned with ([`MAILBOX_IO_PROFILE`],
//! [`MAILBOX_STREAM_CAPACITY`]) — that is "what a mailbox IS", which belongs
//! with the address rather than with the policy that inspects writes to it.
//!
//! Split from `mailbox_stamping_policy` because they answer different
//! questions and only one direction of dependency exists: stamping asks "is
//! this path a message log" and therefore imports from here; nothing here
//! needs to know a stamp exists.
//!
//! Naming, decided with the kernel lead: a conversation's log is a
//! `transcript`, not an `inbox`. An inbox names a per-recipient,
//! receive-only mailbox, while this log is bidirectional — A's
//! message and B's reply are the same stream, each side filtering its own
//! writes. Naming it for one endpoint would reinstate the two-inbox model that
//! conversations replace.

/// io_profile waterfall for an A2A message-log DT_STREAM: `wal`
/// (raft-replicated, so a message survives its sender and reaches other
/// machines) when federation is up, else the node-local `memory` terminal.
/// SSOT for the mailbox backing — a2a owns "what a mailbox *is*"; the kernel
/// resolves the concrete backend from this preference order (see
/// `Kernel::install_stream_backend`). Every provisioner
/// ([`crate::ensure_mailbox_stream`], and via it the per-pid
/// `/proc/{pid}/transcript` pipe and the conversation transcript) goes
/// through this one string rather than re-declaring `"wal,memory"`.
pub const MAILBOX_IO_PROFILE: &str = "wal,memory";

/// Capacity (cold-storage retention budget, in bytes) of an A2A message-log
/// DT_STREAM — the inode capacity threaded to `Kernel::install_stream_backend`.
/// SSOT shared by every provisioner.
///
/// Non-zero deliberately. A `wal,memory` stream created with capacity 0 is a
/// legal "keep forever" budget FOR WAL, but when the waterfall falls through to
/// `memory` it becomes a 0-byte ring that rejects every frame as `Oversized` —
/// a stream that exists, accepts a create, and can never hold a message. That
/// is how #276 lost mail.
pub const MAILBOX_STREAM_CAPACITY: usize = 65_536;

/// Mount base for persistent, per-identity agent presences. An agent `name`'s
/// presence is `{A2A_INBOX_BASE}/{name}/`. SSOT for the `/agents` convention
/// the sudocode mailbox base and the federation-mount default
/// (`--cluster-init-mount /agents=<zone>`) must agree on.
pub const A2A_INBOX_BASE: &str = "/agents";

const GENERATION_PREFIX: &str = "generation-";

/// Path segment introducing the logs of what an agent sent, one per recipient.
const SENT_SEGMENT: &str = "/sent/";

/// An agent name as one path segment. A foreign agent is known by a name with
/// slashes in it. Every name has one spelling, and [`agent_of_segment`] reads
/// back no other.
fn agent_segment(agent_name: &str) -> String {
    let dots = matches!(agent_name, "." | "..");
    let mut segment = String::with_capacity(agent_name.len());
    for c in agent_name.chars() {
        if c.is_ascii_control() || matches!(c, '%' | '/' | '\\') || (dots && c == '.') {
            segment.push_str(&format!("%{:02X}", u32::from(c)));
        } else {
            segment.push(c);
        }
    }
    segment
}

/// The agent a path segment names; `None` unless [`agent_segment`] wrote it.
#[must_use]
pub fn agent_of_segment(segment: &str) -> Option<String> {
    let mut parts = segment.split('%');
    let mut name = parts.next()?.to_owned();
    for part in parts {
        let code = u8::from_str_radix(part.get(..2)?, 16).ok()?;
        name.push(char::from(code));
        name.push_str(&part[2..]);
    }
    (!name.is_empty() && agent_segment(&name) == segment).then_some(name)
}

/// Where the agent `agent_name` keeps what it writes: in the home zone of its
/// node, one directory per generation of the name's node binding. A name that
/// moves starts a new directory, and the one it left takes no more writes. The
/// directory says what its number counts, for a reader who knows only the path.
#[must_use]
pub fn agent_home_path(node_id: u64, agent_name: &str, generation: u64) -> String {
    format!(
        "{}{A2A_INBOX_BASE}/{}/{GENERATION_PREFIX}{generation}",
        contracts::home_path(node_id),
        agent_segment(agent_name)
    )
}

/// The log of what `sender` sent to `recipient`, in the sender's own directory
/// ([`agent_home_path`]). It holds one side of the conversation.
#[must_use]
pub fn sent_log_path(node_id: u64, sender: &str, generation: u64, recipient: &str) -> String {
    format!(
        "{}{SENT_SEGMENT}{}{TRANSCRIPT_LEAF}",
        agent_home_path(node_id, sender, generation),
        agent_segment(recipient)
    )
}

/// Matches every log of messages to `recipient`, by the path its home zone
/// stores it at: the one a replicated append wakes a watch with. A match is a
/// reason to look again ([`crate::received_logs`]) and proves nothing else.
#[must_use]
pub fn sent_logs_pattern(recipient: &str) -> String {
    let mut literal = String::new();
    for c in agent_segment(recipient).chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '{' | '}') {
            literal.extend(['[', c, ']']);
        } else {
            literal.push(c);
        }
    }
    format!("{A2A_INBOX_BASE}/*/{GENERATION_PREFIX}*{SENT_SEGMENT}{literal}{TRANSCRIPT_LEAF}")
}

/// What a path inside a home zone is to the agents that write there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentHome {
    /// In the directory of one generation of an agent ([`agent_home_path`]).
    Of { agent_name: String, generation: u64 },
    /// In no agent's directory, or above several of them.
    Shared,
}

/// Reads `zone_path`, a path as its home zone stores it; `None` outside the
/// agents' part of the zone.
#[must_use]
pub fn agent_home_of(zone_path: &str) -> Option<AgentHome> {
    let mut segments = zone_path.split('/').filter(|s| !matches!(*s, "" | "."));
    match segments.next() {
        // The zone itself holds every agent's directory.
        None => return Some(AgentHome::Shared),
        Some(first) if first != A2A_INBOX_BASE.trim_start_matches('/') => return None,
        Some(_) => {}
    }
    let home = segments.next().and_then(|segment| {
        let agent_name = agent_of_segment(segment)?;
        let written = segments.next()?.strip_prefix(GENERATION_PREFIX)?;
        let generation: u64 = written.parse().ok()?;
        (generation.to_string() == written).then_some(AgentHome::Of {
            agent_name,
            generation,
        })
    });
    Some(home.unwrap_or(AgentHome::Shared))
}

/// An agent name occupies exactly one path segment.
pub fn valid_agent_segment(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && !value.contains(['/', '\\'])
        && !value.chars().any(char::is_control)
}

/// Legacy attention-state suffix retained for existing stream addresses.
pub const AGENT_STATE_SUFFIX: &str = "/state";

/// Address of a legacy attention stream. Historical entries do not describe
/// the current state of any particular runtime instance.
#[must_use]
pub fn agent_state_path(agent_name: &str) -> String {
    format!("{A2A_INBOX_BASE}/{agent_name}{AGENT_STATE_SUFFIX}")
}

// ── Conversations ──────────────────────────────────────────────────────
//
// A conversation, not a pair of inboxes. `/agents/{name}/transcript` made
// "where has this agent read to" a property of whichever machine ran it, and
// two inboxes that never merge cannot express "has my peer read this" — there
// is no shared offset space to point at. One append-only transcript both
// parties write gives them a shared offset space. Durable streams keep each
// participant's progress in stream metadata. Only legacy readers use files.

/// Root of the conversation store. Flat and cid-keyed: a conversation belongs
/// to its participants, not to either one's subtree, so it cannot live under
/// `/agents/{name}`. Each participant reaches it through a DT_LINK
/// ([`agent_conversation_link_path`]) — the same shape sessions already use,
/// where `/agents/{name}/sessions/<sid>` indexes into a flat `/sessions` store.
pub const CONVERSATIONS_BASE: &str = "/conversations";

/// Leaf of a conversation's append-only message log — the offset-addressed
/// transcript both participants append to. SSOT for the leaf name; the stamp
/// hook's suffix list and the path predicates below all read it from here.
///
/// Durable conversations have one DT_STREAM here. The disk backend stores
/// one JSONL file at the corresponding path under its isolation root.
pub const TRANSCRIPT_LEAF: &str = "/transcript";

/// Path segment introducing a conversation id. Load-bearing for the
/// STRUCTURAL predicates: `/transcript` is a leaf a session transcript, an
/// audit transcript, or any user-named file could also carry, so a bare
/// `ends_with` would admit them all — and
/// [`is_conversation_transcript_path`] is the ENTIRE allow-list a cross-org
/// caller is confined to (see `crate::foreign_containment`). Requiring this
/// segment is what keeps that gate narrow.
const CONVERSATIONS_SEGMENT: &str = "/conversations/";

/// Path segment introducing a conversation's per-participant reader registers.
const READERS_SEGMENT: &str = "/readers/";
const CID_HEX_LEN: usize = 32;

/// Segment under an agent's presence holding its conversation DT_LINKs, so
/// `readdir("{A2A_INBOX_BASE}/{name}/conversations")` is that agent's chat list.
pub const AGENT_CONVERSATIONS_SEGMENT: &str = "/conversations";

/// VFS prefixes whose contents MUST be raft-replicated for A2A to work at all.
///
/// A2A's entire promise is that a message reaches an agent on ANOTHER machine.
/// That holds only if the paths it writes route into a federation zone: an
/// unmounted prefix falls back to this node's own SOLO `root` zone (the
/// fallback in `VFSRouter::try_route`), where the write succeeds, a local read
/// returns it, and the peer never sees it. Nothing errors — the operator finds
/// out from a conversation that silently never arrives.
///
/// Declared HERE, by the subsystem that owns the addresses, rather than left to
/// each deployment's `--cluster-init-mount` line. "Which prefixes A2A needs
/// replicated" is a2a's knowledge and nobody else's; making the operator
/// restate it is how it gets forgotten, and forgetting it fails silently. The
/// composition root reads this list and mounts them automatically, so declaring
/// a federation zone is enough to get a working A2A.
///
/// Adding a prefix here is a DEPLOYMENT-AFFECTING change: it starts being
/// mounted on the next founder boot. That is the intent — a new A2A path that
/// needs replication should arrive already replicated — but it means this list
/// is a contract, not a convenience.
pub const REPLICATED_PREFIXES: &[&str] = &[A2A_INBOX_BASE, CONVERSATIONS_BASE];

/// The conversation id for an unordered pair of agent names.
///
/// Deterministic and order-free: both sides compute the same id from the names
/// alone, with no coordination and no registry lookup, so `send(to = "bob")`
/// resolves to a conversation without either party having run first. Sorting
/// the pair is what makes it unordered — `f(a, b) == f(b, a)` — which is what
/// gives 1:1 chat-app semantics: exactly ONE thread per pair, created
/// idempotently by whoever writes first.
///
/// This uniqueness rule is load-bearing beyond convenience. It is what keeps
/// `to = <name>` unambiguous, so that adding group conversations later (an
/// explicitly minted cid addressed as `conversation = <cid>`) does not change
/// what `to` means for the 1:1 case.
///
/// The names are separated by a NUL rather than a printable character because
/// agent names are user-chosen: with a `-` separator the pairs `("a-b", "c")`
/// and `("a", "b-c")` hash identically, silently merging two conversations.
/// NUL cannot occur in a name that is usable as a path segment.
///
/// BLAKE3 (the hash this repo already uses for content addressing) truncated to
/// 32 hex chars = 128 bits — collision-negligible for a name space this size,
/// and short enough to stay readable in a path.
#[must_use]
pub fn conversation_id(a: &str, b: &str) -> String {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = blake3::Hasher::new();
    hasher.update(first.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(second.as_bytes());
    hasher.finalize().to_hex()[..CID_HEX_LEN].to_string()
}

fn conversation_path(cid: &str, suffix: impl std::fmt::Display) -> String {
    format!("{CONVERSATIONS_BASE}/{cid}{suffix}")
}

/// Canonical target of both contact links for one conversation.
#[must_use]
pub fn conversation_root_path(cid: &str) -> String {
    conversation_path(cid, "")
}

/// The append-only transcript of conversation `cid`
/// (`/conversations/{cid}/transcript`).
#[must_use]
pub fn conversation_transcript_path(cid: &str) -> String {
    conversation_path(cid, TRANSCRIPT_LEAF)
}

/// Legacy reader register. A durable receiver uses its stream read receipt.
#[must_use]
pub fn conversation_reader_path(cid: &str, agent_name: &str) -> String {
    conversation_path(cid, format_args!("{READERS_SEGMENT}{agent_name}"))
}

/// Both generations must compete for one resource before the first contact.
/// On VFS this advisory name creates no inode. A lock on the agent directory
/// would also cover its workspace and a lock on the index would cover peers.
#[must_use]
pub fn receiver_resource(agent_name: &str) -> String {
    format!("{A2A_INBOX_BASE}/{agent_name}/receiver.lock")
}

/// The immediate children name this actor's contacts.
#[must_use]
pub fn conversation_index(agent_name: &str) -> String {
    format!("{A2A_INBOX_BASE}/{agent_name}{AGENT_CONVERSATIONS_SEGMENT}")
}

/// `agent`'s DT_LINK to its conversation with `peer`
/// (`/agents/{agent}/conversations/{peer}`) — the chat-list index entry.
///
/// A pointer, not the bytes: `readdir("/agents/{name}")` still lists that
/// agent's presence, and `readdir("/agents/{name}/conversations")` is its chat
/// list, while the conversation itself stays single-instance under
/// [`CONVERSATIONS_BASE`] so both participants read and write the same log.
///
/// # Why the leaf is the PEER, not the cid
///
/// The cid is a BLAKE3 digest and therefore one-way: given
/// `/agents/win-ai/conversations/<32 hex>` there is no way back to "this is my
/// conversation with mac-ai". That breaks the index's whole purpose twice
/// over. A receiver discovers which transcripts to tail by listing this
/// directory, and with cid leaves it learns only that N conversations exist,
/// not who they are with — so it cannot derive a single transcript path.
/// And a human running `ls` sees a wall of hashes.
///
/// Keying by peer keeps the directory both machine- and human-readable, and
/// costs nothing: the cid is recomputed from the pair on demand
/// ([`conversation_id`]), which is exactly what makes it derivable rather than
/// allocated.
///
/// Group conversations, when they arrive, key by their minted cid instead —
/// unambiguous against this, since a 32-hex-char id cannot collide with an
/// agent name.
#[must_use]
pub fn agent_conversation_link_path(agent_name: &str, peer_name: &str) -> String {
    format!("{}/{peer_name}", conversation_index(agent_name))
}

/// Whether `path` is an agent's chat list (`/agents/<name>/conversations`) or
/// one entry inside it.
///
/// Shape-checked rather than prefix-checked, because
/// [`crate::foreign_containment`] opens these to a foreign caller. A prefix
/// test would hand it the whole `/agents` subtree, and the shallower shapes
/// are indistinguishable from things that must stay closed: `/agents/<name>`
/// and `/agents/secrets.txt` are both two segments, so admitting the depth
/// admits the file.
///
/// A recipient's chat list already exists by the time anyone writes to it —
/// an agent announces itself by creating it before it starts listening — so
/// the entry is the only thing a sender needs to add.
#[must_use]
pub fn is_conversation_index_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix(A2A_INBOX_BASE) else {
        return false;
    };
    // `/agentsfoo` strips to `foo`, which is not under `/agents` at all.
    if !(rest.is_empty() || rest.starts_with('/')) {
        return false;
    }
    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    // `AGENT_CONVERSATIONS_SEGMENT` is `/conversations`; the leading slash is
    // gone once split, so compare against its trimmed form rather than
    // re-spelling the word.
    let index_dir = AGENT_CONVERSATIONS_SEGMENT.trim_start_matches('/');
    // Segments after `/agents`: [agent, "conversations"] is the chat list and
    // one more is an entry in it. Nothing shallower — see the note above on
    // why depth alone cannot tell a presence directory from a stray file.
    match segments.as_slice() {
        [_, dir] => *dir == index_dir,
        [_, dir, peer] => *dir == index_dir && !peer.is_empty(),
        _ => false,
    }
}

/// Whether `path` is a conversation transcript
/// (`…/conversations/<cid>/transcript`) — the one message-log shape.
///
/// This single predicate drives the `from` stamp, the fail-closed rejection of
/// an unauthenticated write, and the entire allow-list
/// [`crate::foreign_containment`] confines a cross-org caller to. Whatever it
/// admits is stamped, refused when unauthenticated, and reachable by a guest,
/// so widening it is never cosmetic.
///
/// Structural rather than a bare suffix test: `/transcript` alone would admit
/// a session transcript, an audit transcript, or anything a user happens to
/// name that way, handing a foreign agent every such path in the tree.
///
/// FAIL-SAFE and mount-independent by construction. Deliberately NOT keyed off
/// the A2A mount point (`/agents`, operator-configurable via
/// `NEXUS_FEDERATION_MOUNTS`): keying on the mount would fail UNSAFE, silently
/// skipping the gate for a log under a differently-named mount. Over-including
/// an oddly-placed file is the safe direction for a security gate.
///
/// It MUST stay in agreement with the hook's declared suffixes
/// ([`crate::MAILBOX_WRITE_SUFFIXES`]): a path the hook does not claim is never
/// cloned into the write context, so the stamp never runs and `from` becomes
/// whatever the writer typed.
#[must_use]
pub fn is_conversation_transcript_path(path: &str) -> bool {
    path.ends_with(TRANSCRIPT_LEAF) && path.contains(CONVERSATIONS_SEGMENT)
}

/// Whether `path` is a message log: a conversation's transcript, or the log of
/// what one agent sent to another ([`sent_log_path`]). Mount-independent for the
/// reason [`is_conversation_transcript_path`] gives. Apart from it, because that
/// one also says what a foreign agent reaches, and no home zone is among that.
#[must_use]
pub fn is_message_log_path(path: &str) -> bool {
    is_conversation_transcript_path(path)
        || (path.ends_with(TRANSCRIPT_LEAF) && path.contains(SENT_SEGMENT))
}

/// Whether `path` is a conversation reader register
/// (`…/conversations/<cid>/readers/<agent>`).
///
/// Separate from [`is_conversation_transcript_path`] ON PURPOSE. A reader register is
/// readable by a peer — that is how readiness is observed without a relay — but
/// it must never fall inside a foreign agent's WRITE scope: moving someone
/// else's read position silently skips their inbound messages, which is a
/// denial of delivery that leaves no trace. `crate::foreign_containment` admits
/// this predicate for reads only.
#[must_use]
pub fn is_conversation_reader_path(path: &str) -> bool {
    path.contains(CONVERSATIONS_SEGMENT) && path.contains(READERS_SEGMENT)
}

/// Recognize only the service-owned namespace on the resolved volume.
/// The wider stamp predicate also includes paths inside user workspaces.
fn pair_entry(path: &str) -> Option<(&str, &str)> {
    let relative = path.strip_prefix(CONVERSATIONS_SEGMENT)?;
    let (cid, suffix) = relative.split_at_checked(CID_HEX_LEN)?;
    let valid = cid.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then_some((cid, suffix))
}

pub(crate) fn pair_transcript_id(path: &str) -> Option<&str> {
    let (cid, suffix) = pair_entry(path)?;
    (suffix == TRANSCRIPT_LEAF).then_some(cid)
}

/// Only direct children of the canonical per-pair reader directory carry
/// legacy progress. Do not reinterpret matching suffixes in user workspaces.
pub(crate) fn reader_transcript(path: &str) -> Option<String> {
    let (cid, suffix) = pair_entry(path)?;
    let leaf = suffix.strip_prefix(READERS_SEGMENT)?;
    valid_agent_segment(leaf).then(|| conversation_transcript_path(cid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agent_name_has_one_spelling_as_a_path_segment() {
        for (name, segment) in [
            ("bob", "bob"),
            ("hospital-a/agent/bob", "hospital-a%2Fagent%2Fbob"),
            ("50%", "50%25"),
            ("..", "%2E%2E"),
            ("a.b", "a.b"),
            ("\u{540d}\u{5b57}", "\u{540d}\u{5b57}"),
        ] {
            assert_eq!(agent_segment(name), segment);
            assert_eq!(agent_of_segment(segment).as_deref(), Some(name));
        }
        for other in ["", "..", "%62ob", "a%2fb", "a%2", "a%", "%+2", "a%\u{540d}"] {
            assert_eq!(agent_of_segment(other), None, "{other}");
        }
        let log = sent_log_path(7, "bob", 2, "hospital-a/agent/eve");
        assert_eq!(
            log.strip_prefix(&contracts::home_path(7)),
            Some("/agents/bob/generation-2/sent/hospital-a%2Fagent%2Feve/transcript")
        );
    }

    #[test]
    fn a_sent_log_is_stamped_and_is_not_a_foreign_agents_to_reach() {
        let log = sent_log_path(7, "bob", 1, "alice");
        assert!(is_message_log_path(&log));
        assert!(is_message_log_path(&conversation_transcript_path("c")));
        assert!(!is_conversation_transcript_path(&log));
        assert!(!is_message_log_path("/workspace/transcript"));
    }

    #[test]
    fn the_pattern_of_received_logs_takes_the_recipient_literally() {
        assert_eq!(
            sent_logs_pattern("alice"),
            "/agents/*/generation-*/sent/alice/transcript"
        );
        assert_eq!(
            sent_logs_pattern("a*[b]/c"),
            "/agents/*/generation-*/sent/a[*][[]b[]]%2Fc/transcript"
        );
    }

    #[test]
    fn an_agent_home_is_read_back_from_the_path_its_zone_stores() {
        let path = agent_home_path(7, "bob", 2);
        let stored = path.strip_prefix(&contracts::home_path(7)).unwrap();
        let bob = Some(AgentHome::Of {
            agent_name: "bob".into(),
            generation: 2,
        });
        assert_eq!(agent_home_of(stored), bob);
        assert_eq!(
            agent_home_of("/agents/bob/generation-2/sent/alice/transcript"),
            bob
        );
        // Another spelling of the same place is the same place.
        assert_eq!(agent_home_of("//agents/./bob//generation-2/"), bob);
        for shared in [
            "/",
            "/agents",
            "/agents/bob",
            "/agents/bob/generation-02",
            "/agents/bob/2",
        ] {
            assert_eq!(agent_home_of(shared), Some(AgentHome::Shared), "{shared}");
        }
        for outside in ["/notes.txt", "/agentsfoo/bob/generation-2"] {
            assert_eq!(agent_home_of(outside), None, "{outside}");
        }
    }

    /// One conversation per unordered pair, derivable by either side alone.
    /// A cross-language pin.
    ///
    /// The Docker co-host duet E2E derives this same id in Python
    /// (`nexus/tests/e2e/docker/test_cohost_duet_e2e.py`) to address the
    /// conversation it seeds before a live agent replies into it. Two
    /// implementations of one derivation drift silently: the test would
    /// provision a conversation the agent never looks at and fail as "no
    /// reply", pointing at the LLM or the poller rather than at the id. The
    /// literal is what makes the two provably agree.
    #[test]
    fn conversation_id_matches_the_cross_language_literal() {
        assert_eq!(
            conversation_id("mac-ai", "win-ai"),
            "211de372cab12e723fee2c1426ca0651"
        );
    }

    #[test]
    fn conversation_id_is_deterministic_and_order_free() {
        assert_eq!(
            conversation_id("win-ai", "mac-ai"),
            conversation_id("mac-ai", "win-ai"),
            "the pair is unordered — both sides must derive the same id with no coordination"
        );
        assert_eq!(conversation_id("a", "b"), conversation_id("a", "b"));
        assert_ne!(conversation_id("a", "b"), conversation_id("a", "c"));
        // Path-safe and stable in length.
        let cid = conversation_id("win-ai", "mac-ai");
        assert_eq!(cid.len(), 32);
        assert!(cid.chars().all(|c| c.is_ascii_hexdigit()), "{cid}");
    }

    /// The NUL separator is what stops two different pairs sharing one id.
    ///
    /// Agent names are user-chosen, so any printable separator can occur inside
    /// one. With a `-` join, `("a-b", "c")` and `("a", "b-c")` both hash
    /// `"a-b-c"` — two unrelated pairs silently merged into one conversation,
    /// each reading the other's messages.
    #[test]
    fn conversation_id_separator_prevents_pair_ambiguity() {
        assert_ne!(
            conversation_id("a-b", "c"),
            conversation_id("a", "b-c"),
            "a separator that can appear in a name would merge two distinct pairs"
        );
    }

    /// Every conversation path composes from the SSOTs, and the transcript a
    /// provisioner creates is recognised by the fail-closed predicate.
    #[test]
    fn conversation_paths_compose_from_the_ssots() {
        let cid = conversation_id("win-ai", "mac-ai");

        let transcript = conversation_transcript_path(&cid);
        assert_eq!(transcript, format!("/conversations/{cid}/transcript"));
        assert!(transcript.starts_with(CONVERSATIONS_BASE));
        assert!(transcript.ends_with(TRANSCRIPT_LEAF));

        assert_eq!(
            conversation_reader_path(&cid, "win-ai"),
            format!("/conversations/{cid}/readers/win-ai")
        );
        // The chat-list index lives under the agent's presence and points AT
        // the shared conversation — `readdir` on it is that agent's chat list.
        //
        // Keyed by the PEER, not the cid: a BLAKE3 digest is one-way, so a
        // cid-named entry would tell a receiver that a conversation exists
        // without telling it with whom — and it could then derive no transcript
        // path at all. The cid is recomputed from the pair on demand.
        assert_eq!(
            agent_conversation_link_path("win-ai", "mac-ai"),
            "/agents/win-ai/conversations/mac-ai"
        );
        assert_eq!(
            agent_conversation_link_path("mac-ai", "win-ai"),
            "/agents/mac-ai/conversations/win-ai",
            "each side's entry names the other participant"
        );
        // Integration invariant: what we provision MUST be what the gate
        // recognises, or the `from`-guarantee silently skips the very logs we
        // create.
        assert!(is_conversation_transcript_path(&transcript));
    }
}
