//! Syscall credential carried through every kernel operation.
//!
//! Lifted out of `rust/kernel/src/kernel.rs` so out-of-kernel
//! services (`rust/services/src/{acp,managed_agent,…}/`) can build
//! `OperationContext` values for system-tier calls without pulling
//! kernel as a dep just for this struct. Kernel re-exports under
//! the historical `kernel::kernel::OperationContext` path so every
//! existing call site keeps compiling.
//!
//! Analogous to Linux `struct cred` — immutable after construction.
//! Constructed by thin wrappers (Python, gRPC, in-process service
//! calls) with identity fields. The kernel uses `zone_id` for
//! routing; hooks use the full context.

/// ## `user_id` is the principal; `agent_id` is the actor
///
/// They name two different things and are equal in the common case, which is
/// what makes the distinction easy to lose:
///
/// * `user_id` — **on whose behalf** the operation runs. The one an audit
///   trail attributes to.
/// * `agent_id` — **who performed it**. `Some` only for an agent-initiated
///   operation, and unforgeable: the A2A stamp hook binds an envelope's `from`
///   to it, and the only way to hold one is to hold that agent's credential.
///
/// An agent acting for itself sets both to its own name, so `agent_id ==
/// user_id`. A session credential — an agent minted to act for a person —
/// sets `agent_id` to the session identity and `user_id` to its owner, so
/// **`agent_id != user_id` is exactly the test for delegated action**, with no
/// third field to keep in sync.
///
/// Do not add an `owner_id`. It would duplicate `user_id` for the delegated
/// case and be meaningless for every other one, and two fields that must agree
/// are two fields that can disagree.
#[derive(Clone, Debug)]
pub struct OperationContext {
    /// The principal this operation runs on behalf of — a human user, a
    /// service account, or an agent acting for itself. See the type docs: this
    /// is the attribution identity, distinct from `agent_id`, the actor.
    pub user_id: String,
    /// Routing zone — NexusFS instance zone for mount lookup
    /// (always set).
    pub zone_id: String,
    /// Admin privilege flag.
    pub is_admin: bool,
    /// The acting agent (optional, for agent-initiated operations). Equal to
    /// `user_id` when an agent acts for itself; different when it acts for
    /// someone, which is the delegated case. See the type docs.
    pub agent_id: Option<String>,
    /// Cross-org trust domain for a FOREIGN agent, set by
    /// `classify_peer_cert`: `None` = domestic (a cluster-CA identity),
    /// `Some(td)` = an external org whose CA was `foreign-ca register`ed.
    /// The permission gate reads this to contain a foreign agent to its
    /// mailbox; a domestic caller (`None`) is never restricted by it.
    pub trust_domain: Option<String>,
    /// System operation flag (bypasses all checks).
    pub is_system: bool,
    /// Group memberships for ReBAC.
    pub groups: Vec<String>,
    /// Granted admin capabilities (e.g. "MANAGE_ZONES",
    /// "READ_ALL").
    pub admin_capabilities: Vec<String>,
    /// Subject type for ReBAC (default: "user").
    pub subject_type: String,
    /// Subject ID for ReBAC (defaults to user_id).
    pub subject_id: Option<String>,
    /// Audit trail correlation ID.
    pub request_id: String,
    /// Caller's zone_id (None = no zone restriction). Distinct
    /// from routing zone_id.
    pub context_zone_id: Option<String>,
    /// Federation zone permission grants — list of (zone_id,
    /// perm_chars) pairs.  Non-federation tokens carry an empty Vec.
    /// Threaded through the Rust boundary so the permission gate can
    /// enforce zone allow-lists without the Python ContextVar hack
    /// (`request_zone_perms_scope`).
    pub zone_perms: Vec<(String, String)>,
    /// True for a federation-visible operation. Peer-served reads set this
    /// flag so a local miss cannot start another round of peer requests.
    pub propagates_cross_node: bool,
}

impl OperationContext {
    pub fn new(
        user_id: &str,
        zone_id: &str,
        is_admin: bool,
        agent_id: Option<&str>,
        is_system: bool,
    ) -> Self {
        Self {
            user_id: user_id.to_string(),
            zone_id: zone_id.to_string(),
            is_admin,
            agent_id: agent_id.map(|s| s.to_string()),
            trust_domain: None,
            is_system,
            groups: Vec::new(),
            admin_capabilities: Vec::new(),
            subject_type: "user".to_string(),
            subject_id: None,
            request_id: String::new(),
            context_zone_id: None,
            zone_perms: Vec::new(),
            // Default: local-only consumer.  sys_write callers and
            // peer-served `BlobFetcher::read` flip this to `true` at
            // their explicit construction sites.
            propagates_cross_node: false,
        }
    }

    /// Whether the operation is already federation-visible.
    #[inline]
    pub fn propagates_cross_node(&self) -> bool {
        self.propagates_cross_node
    }

    /// True when this operation can fan out to peers on local
    /// backend miss in a federated zone.  Strictly the negation of
    /// `propagates_cross_node()` — already-peer-served calls (which
    /// have `propagates_cross_node = true`) MUST NOT fan out again,
    /// or a misrouted read loops forever.
    #[inline]
    pub fn fan_out_allowed(&self) -> bool {
        !self.propagates_cross_node
    }
}
