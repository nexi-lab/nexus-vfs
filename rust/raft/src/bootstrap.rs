//! Daemon boot decision layer for the unified bring-up (S3 完全体).
//!
//! Purpose: replace the unconditional `bootstrap_static_async` call at
//! the federation branch of `run_daemon` (in `rust/profiles/cluster/
//! src/main.rs`) with a typed decision matrix.  Before this module the
//! operator had to hand-script founder vs joiner semantics via three
//! separate env-var / CLI combinations across two entry points
//! (`daemon` and offline `join` sidecar); after, the daemon reads the
//! combined `(identity.peers, --peers, NEXUS_FEDERATION_ZONES)` triple
//! and dispatches deterministically.
//!
//! This is a **pure decision layer**.  No I/O, no env access, no
//! ZoneManager coupling.  Callers (the cluster binary) parse env vars,
//! load identity, resolve peer addresses — and then hand the resulting
//! [`BootConfig`] to [`plan_boot_action`].  The returned [`BootAction`]
//! carries all payload the caller needs to drive the corresponding
//! existing primitive (`bootstrap_static_async`,
//! `bootstrap_or_join_zone`, or `std::process::exit(1)`).
//!
//! The decision function itself never returns an error — its output
//! `FailLoud` variant is the diagnostic path.  Callers surface the
//! reason + hint to stderr and exit non-zero rather than propagating a
//! `Result`; boot-time misconfig is not recoverable.
//!
//! ### Decision matrix
//!
//! `has_disk_state = <data_dir>/root/raft/` — presence of persisted
//! ConfState.  When true it dominates all operator inputs: the daemon
//! resumes from disk and env vars are advisory (this is the S3 Phase
//! G replacement for the deleted `--bootstrap-mode restart`).  When
//! false the fresh-boot decision matrix runs:
//!
//! | has_disk_state | identity.peers | CLI --peers | NEXUS_FEDERATION_ZONES | Action |
//! |---|---|---|---|---|
//! | **true** | any | any | any | [`BootAction::Resume`] — restart from disk |
//! | false | empty | empty | set | [`BootAction::StaticFounder`] — auto-create SOLO |
//! | false | empty | empty | unset | [`BootAction::StaticFounder`] (empty) — root only, no federation zones |
//! | false | empty | non-empty | unset | [`BootAction::JoinFederationZones`] — joiner (fresh, DiscoverZones) |
//! | false | non-empty | any | unset | [`BootAction::JoinFederationZones`] — joiner (return, identity.zones) |
//! | false | non-empty | any | set | [`BootAction::FailLoud`] — split-brain trap (PR #112) |
//! | false | empty | non-empty | set | [`BootAction::FailLoud`] — ambiguous (Phase A) |
//! | false | empty (identity.zones non-empty) | empty | unset | [`BootAction::FailLoud`] — zones with no seed |
//!
//! ### Symmetric-boot race
//!
//! Two fresh nodes with `--peers` pointed at each other + neither
//! declares `NEXUS_FEDERATION_ZONES` both hit row 3.  Each retries
//! `bootstrap_or_join_zone` up to `BOUNDED_JOIN_ATTEMPTS` rounds against a
//! peer that itself has no zones (JoinZone RPC fails until a founder
//! exists).  After ~2 min both fail loud.  This is intentional — the
//! operator must break symmetry by declaring which node is the
//! founder (row 1) via `NEXUS_FEDERATION_ZONES`.  No tie-breaker in
//! this layer; fail-loud is the tie-breaker.

use std::collections::BTreeMap;

use crate::identity::IdentityZone;
use crate::transport::NodeAddress;

/// Boot-time configuration the cluster binary hands to
/// [`plan_boot_action`].  Every field is *derived from* an operator
/// input (env var, CLI arg, on-disk file) but this struct itself is
/// I/O-free; the parsing happens upstream in `main.rs` so this crate
/// stays env-var-agnostic.
#[derive(Debug, Clone)]
pub struct BootConfig {
    /// Peer address book previously persisted to `identity.json`.
    /// One string per peer in the operator-facing bare `"host:port"`
    /// form (identity's on-disk schema).  Non-empty means this node
    /// has seen peers on a prior boot and should treat itself as a
    /// returning member unless the operator has explicitly changed
    /// role via `NEXUS_FEDERATION_ZONES`.
    pub identity_persisted_peers: Vec<String>,

    /// CLI `--peers` / `NEXUS_PEERS` parsed via
    /// `NodeAddress::parse_peer_list_operator`.  Empty when the
    /// operator did not pass any.  This is the CLI-only view; it is
    /// NOT the identity ∪ CLI union (that is
    /// `identity_persisted_peers` which was rewritten to the union at
    /// `open_zone_manager` time).  Kept as `NodeAddress` so
    /// [`BootAction::JoinFederationZones`] can forward the parsed
    /// entries into `bootstrap_or_join_zone` without a re-parse.
    pub cli_peer_addrs: Vec<NodeAddress>,

    /// `NEXUS_FEDERATION_ZONES` parsed into a deduped, ordered list of
    /// zone ids.  Empty when unset.
    pub federation_zones: Vec<String>,

    /// `NEXUS_FEDERATION_MOUNTS` parsed into `global_path → zone_id`.
    /// Empty when unset.  Passed through verbatim in the founder /
    /// joiner action so callers can call the same downstream primitive
    /// they used pre-refactor.
    pub federation_mounts: BTreeMap<String, String>,

    /// Retired knob.  Phase G deleted `NEXUS_BOOTSTRAP_NEW` — matrix
    /// row 0 (`has_disk_state`) covers restart-from-disk without the
    /// operator declaring a "this is a fresh bootstrap" flag.  Kept as
    /// a `bool` field for struct-literal backwards compat with older
    /// callers; always set to `false` in `run_daemon`.
    pub bootstrap_new: bool,

    /// `<data_dir>/root/raft/` exists on disk — the daemon has
    /// persisted ConfState from a prior boot.  Phase G row 0: when
    /// true, `plan_boot_action` returns `Resume` and env-declared
    /// federation zones are advisory; ConfState + DT_MOUNT entries in
    /// raft state are the authoritative SSOT.
    pub has_disk_state: bool,

    /// Per-zone role intent loaded from `identity.json` (S3 Phase B),
    /// recorded when each zone was set up on this node.  Used by
    /// [`plan_boot_action`] to promote row-4 returning-joiner from a
    /// no-op into an auto-JoinZone dispatch against each remembered zone.
    pub identity_zones: Vec<IdentityZone>,
}

/// What the daemon should do at the federation branch of boot,
/// given a resolved [`BootConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootAction {
    /// Founder path — this node auto-creates each declared zone as a
    /// SOLO 1-voter cluster and installs the DT_MOUNT entries
    /// (`ZoneManager::bootstrap_static_async(zones, mounts)`).
    StaticFounder {
        zones: Vec<String>,
        mounts: BTreeMap<String, String>,
    },

    /// Joiner path — this node dispatches a per-zone
    /// `bootstrap_or_join_zone(..., max_attempts=Some(BOUNDED_JOIN_ATTEMPTS),
    /// as_learner=<per-zone>)` against `peers` for each zone in
    /// `zones`.  Reuses the same primitive `run_join` calls.
    ///
    /// An empty zone list requests first-time discovery. A returning node
    /// rejoins the named zones in its identity with their corresponding roles.
    /// Membership changes go through the leader's normal admission path.
    JoinFederationZones {
        peers: Vec<NodeAddress>,
        zones: Vec<String>,
        as_learner_per_zone: Vec<bool>,
        mounts: BTreeMap<String, String>,
    },

    /// Restart from disk — `data_dir_has_root=true` means the raft
    /// state machines rehydrate from persisted redb state and the
    /// daemon simply resumes.  `identity.zones` does NOT drive fresh
    /// JoinZone RPCs; the DT_MOUNT + ConfState entries already on disk
    /// are the authoritative SSOT.  Overrides all other
    /// operator inputs (`--peers` and `NEXUS_FEDERATION_ZONES` are
    /// treated as advisory when the daemon has persisted state) —
    /// stale env vars from a container recipe should not clobber
    /// authoritative disk state.
    ///
    /// S3 Phase G — replaces the deleted `BootstrapMode::Restart`
    /// concept.  Formerly the operator declared `--bootstrap-mode
    /// restart` explicitly; now the daemon auto-detects it from
    /// `<data_dir>/root/raft/` presence.
    Resume,

    /// Boot-time misconfig the daemon refuses to recover from.
    /// Caller surfaces `reason` + `hint` and exits non-zero.
    ///
    /// `reason` is a short `&'static str` category (used in exit-code
    /// grep, telemetry, tests).  `hint` is an operator-actionable
    /// paragraph including the offending values so the log line is
    /// self-contained.
    FailLoud { reason: &'static str, hint: String },
}

/// Reason tag for the identity ∪ zones-set split-brain trap
/// (existing PR #112 guard — replayed here so both the guard and this
/// decision layer surface the same tag in logs / tests).
pub const REASON_SPLIT_BRAIN_IDENTITY_AND_ZONES: &str = "split_brain_identity_and_zones";

/// Reason tag for the NEW ambiguous-boot trap: empty identity +
/// non-empty CLI peers + `NEXUS_FEDERATION_ZONES` set.  The operator
/// declared both "I am a founder" (via `NEXUS_FEDERATION_ZONES`) and
/// "here are other nodes to talk to" (via `--peers`) with no persisted
/// history to disambiguate.  Racing with another fresh founder on
/// those peers deterministically produces two disjoint SOLO clusters
/// sharing zone names.  Refuse rather than roll dice.
pub const REASON_AMBIGUOUS_FRESH_FOUNDER_WITH_PEERS: &str = "ambiguous_fresh_founder_with_peers";

/// Reason tag: `identity.json` remembers zones this node participates in,
/// but no seed address (CLI `--peers` or `identity.peers`) exists to rejoin
/// them through. Founding them again would split them from their surviving
/// members, so the boot refuses instead.
pub const REASON_ZONES_WITHOUT_SEEDS: &str = "identity_zones_without_seed_addresses";

/// Decide what the daemon should do at the federation branch of boot.
///
/// Total function — no `Result` return; misconfig is surfaced via
/// [`BootAction::FailLoud`] so callers uniformly funnel through one
/// exit-code path.
///
/// ### Decision matrix
///
/// | # | has_disk_state | identity.peers | CLI --peers | `NEXUS_FEDERATION_ZONES` | Action |
/// |---|---|---|---|---|---|
/// | 0 | **true**   | any       | any       | any     | [`BootAction::Resume`] — restart from disk (Phase G) |
/// | 1 | false      | empty     | empty     | set     | [`BootAction::StaticFounder`] — auto-create SOLO |
/// | 2 | false      | empty     | empty     | unset   | [`BootAction::StaticFounder`] with no zones — root only |
/// | 3 | false      | empty     | non-empty | unset   | [`BootAction::JoinFederationZones`] — joiner (fresh, DiscoverZones) |
/// | 4 | false      | non-empty | any       | unset   | [`BootAction::JoinFederationZones`] — joiner (return, identity.zones) |
/// | 5 | false      | non-empty | any       | set     | [`BootAction::FailLoud`] — split-brain trap (PR #112) |
/// | 6 | false      | empty     | non-empty | set     | [`BootAction::FailLoud`] — ambiguous (Phase A NEW) |
/// | 7 | false      | empty, identity.zones non-empty | empty | unset | [`BootAction::FailLoud`] — zones with no seed |
///
/// Precedence: row 0 (`has_disk_state=true`) dominates unconditionally
/// — persisted raft state is authoritative, env vars are advisory.
/// Otherwise rows 5 + 6 fire first (fail-loud), then row 1 (founder),
/// then row 7 (fail-loud), then rows 3/4 (joiner), then row 2 (dynamic
/// fallback).  Row 5 vs
/// row 6: when both identity peers AND CLI peers exist alongside
/// zones, row 5 wins — the identity signal is more persistent.
///
/// `NEXUS_FEDERATION_MOUNTS` counts as "zones set" for the matrix
/// (either env var triggers the founder / trap semantics — the
/// federation branch acts uniformly on the union).
impl BootAction {
    /// Does this action need the node's root zone bootstrapped?
    ///
    /// Every action except `FailLoud` (the boot is about to abort) does. The
    /// root zone is not a federation concept — it is the node's own SOLO
    /// one-voter raft group, and the kernel owns it unconditionally: founders
    /// create it, joiners use it as the parent zone for federation DT_MOUNT
    /// entries, `Resume` picks up whatever ConfState is on disk, and a daemon
    /// with nothing declared still gets one so that anything raft-backed —
    /// DT_MOUNT, the share registry, WAL streams, credential records — has a
    /// home.
    ///
    /// Lives here rather than in the daemon so there is ONE definition of
    /// "needs root" instead of one re-derived per call site.
    pub fn needs_root_zone(&self) -> bool {
        !matches!(self, Self::FailLoud { .. })
    }
}

pub fn plan_boot_action(cfg: &BootConfig) -> BootAction {
    // S3 Phase G — data_dir_has_root wins over every operator input.
    // Restart-from-disk is authoritative: the persisted ConfState and
    // DT_MOUNT entries are the SSOT, env vars declared for a fresh
    // boot must not clobber them.  This absorbs the deleted
    // `BootstrapMode::Restart` case into the same decision layer
    // that Phase A introduced for fresh boots.
    if cfg.has_disk_state {
        return BootAction::Resume;
    }

    let identity_has_peers = !cfg.identity_persisted_peers.is_empty();
    let cli_has_peers = !cfg.cli_peer_addrs.is_empty();
    let zones_set = !cfg.federation_zones.is_empty() || !cfg.federation_mounts.is_empty();

    // Row 5: identity already knows peers AND operator declared
    // founder intent.  Matches PR #112's split-brain guard verbatim —
    // that guard remains in `run_daemon` as defense-in-depth, this
    // arm just funnels the same class through the same fail-loud
    // dispatch used by the new row-6 case.
    if identity_has_peers && zones_set {
        return BootAction::FailLoud {
            reason: REASON_SPLIT_BRAIN_IDENTITY_AND_ZONES,
            hint: format!(
                "identity.json already lists peers ({:?}) but NEXUS_FEDERATION_ZONES \
                 is set (zones={:?}).  This is the both-founder misconfig: a node \
                 that already knows peers must join them, not auto-create.  \
                 Either (a) FOUNDER: rm the identity file and re-run, or \
                 (b) JOINER: unset NEXUS_FEDERATION_ZONES / NEXUS_FEDERATION_MOUNTS \
                 and let the daemon join via identity peers.",
                cfg.identity_persisted_peers, cfg.federation_zones,
            ),
        };
    }

    // Row 6 (NEW): fresh disk (no identity peers) but operator passed
    // BOTH `--peers` AND `NEXUS_FEDERATION_ZONES`.  Two contradictory
    // role declarations with no history to break the tie.
    if !identity_has_peers && cli_has_peers && zones_set {
        let peer_strs: Vec<String> = cfg
            .cli_peer_addrs
            .iter()
            .map(NodeAddress::to_operator_str)
            .collect();
        return BootAction::FailLoud {
            reason: REASON_AMBIGUOUS_FRESH_FOUNDER_WITH_PEERS,
            hint: format!(
                "empty identity + --peers={:?} + NEXUS_FEDERATION_ZONES={:?} is \
                 ambiguous.  --peers declares 'I am a joiner, contact these \
                 nodes'; NEXUS_FEDERATION_ZONES declares 'I am a founder, \
                 auto-create these zones'.  Two fresh nodes both booting this \
                 way would deterministically produce a split-brain.  Choose one: \
                 (a) FOUNDER — drop --peers, keep NEXUS_FEDERATION_ZONES, or \
                 (b) JOINER — drop NEXUS_FEDERATION_ZONES / \
                 NEXUS_FEDERATION_MOUNTS, keep --peers.",
                peer_strs, cfg.federation_zones,
            ),
        };
    }

    // Row 1: pure founder — no peers on either side, zones declared.
    if zones_set {
        return BootAction::StaticFounder {
            zones: cfg.federation_zones.clone(),
            mounts: cfg.federation_mounts.clone(),
        };
    }

    // Row 7: identity remembers zones, but nothing to rejoin them through.
    // Root belongs to this node even after a data-dir loss, and a remembered
    // home zone is rejoined by the rule for home zones, never from the record.
    let named: Vec<_> = cfg
        .identity_zones
        .iter()
        .filter(|z| crate::identity::selects_membership(&z.zone_id))
        .collect();
    let identity_has_zones = !named.is_empty();
    if identity_has_zones && !identity_has_peers && !cli_has_peers {
        let zones: Vec<&str> = named.iter().map(|z| z.zone_id.as_str()).collect();
        return BootAction::FailLoud {
            reason: REASON_ZONES_WITHOUT_SEEDS,
            hint: format!(
                "identity.json records zones {zones:?} for this node, the data dir holds \
                 none of them, and no seed address is known (no --peers, no identity \
                 peers).  Pass --peers <host:port> of a live member to rejoin them, or \
                 remove the identity file to start this node afresh."
            ),
        };
    }

    // Rows 3 + 4: peers known + no zones declared → joiner path.  Phase
    // B: identity.zones names the zones to rejoin after a `data_dir`
    // wipe — the S3 auto-reconnect.  When peers are empty, fall through
    // to row 2 (root-only founder).
    if identity_has_peers || cli_has_peers {
        let zones_from_identity: Vec<String> = named.iter().map(|z| z.zone_id.clone()).collect();
        // Phase H: preserve the original join role on rejoin.  A
        // wiped-then-restored learner must present as learner again
        // so the leader's ConfChange is `AddLearnerNode` (which does
        // NOT expand the voter set — quorum stays at the current
        // voter count).  If we hardcoded voter here, a rejoin of a
        // learner would upgrade it to voter — for the 1-voter +
        // N-learners S3 topology that would turn a healthy
        // `[Win_voter, Mac_new_learner]` into a fragile
        // `[Win_voter, Mac_new_voter, Mac_old_learner_ghost]` and
        // eventually wedge on the next wipe (see
        // `docs/federation-architecture.md § 6.3.1` voter
        // wipe-rejoin trap).
        let as_learner_per_zone: Vec<bool> = named
            .iter()
            .map(|z| matches!(z.as_role, crate::identity::IdentityZoneRole::Learner))
            .collect();
        return BootAction::JoinFederationZones {
            peers: cfg.cli_peer_addrs.clone(),
            zones: zones_from_identity,
            as_learner_per_zone,
            // Joiners recover peer exports separately from zone membership.
            // Explicit mount declarations select the founder path above.
            mounts: cfg.federation_mounts.clone(),
        };
    }

    // Row 2: nothing declared at all. The node founds its root zone and
    // nothing else — zero federation zones, zero mounts, zero peers.
    //
    // Root is not federation. It is the node's own SOLO one-voter raft group,
    // and the kernel owns it unconditionally, so that everything raft-backed
    // has a home whether or not the operator ever federates: DT_MOUNT entries,
    // the share registry, WAL streams and pipes, and credential records. It
    // costs a local redb and a tick loop; it does NOT put file syscalls
    // through consensus (`/` keeps its local metastore — the raft group is a
    // control plane, not the data plane), so the hot path is unaffected.
    BootAction::StaticFounder {
        zones: Vec::new(),
        mounts: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli_peer(host: &str, port: u16) -> NodeAddress {
        NodeAddress::new(0, format!("http://{host}:{port}"))
    }

    fn cfg_with(
        identity: Vec<&str>,
        cli: Vec<NodeAddress>,
        zones: Vec<&str>,
        mounts: BTreeMap<String, String>,
    ) -> BootConfig {
        BootConfig {
            identity_persisted_peers: identity.into_iter().map(str::to_string).collect(),
            cli_peer_addrs: cli,
            federation_zones: zones.into_iter().map(str::to_string).collect(),
            federation_mounts: mounts,
            bootstrap_new: false,
            has_disk_state: false,
            identity_zones: Vec::new(),
        }
    }

    fn identity_zone(zone_id: &str) -> IdentityZone {
        IdentityZone {
            zone_id: zone_id.to_string(),
            as_role: crate::identity::IdentityZoneRole::Voter,
        }
    }

    fn mount(path: &str, zone: &str) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert(path.to_string(), zone.to_string());
        m
    }

    // ── Row 0: Phase G — has_disk_state dominates unconditionally ─────
    #[test]
    #[allow(
        clippy::type_complexity,
        reason = "test fixture tuple — clearer than a helper struct"
    )]
    fn row0_disk_state_true_returns_resume_regardless_of_other_inputs() {
        // Every combination that would otherwise dispatch differently
        // — founder inputs, joiner inputs, split-brain shape,
        // ambiguous shape — collapses to Resume when the daemon has
        // persisted state on disk.  This is the Phase G promise: env
        // vars are advisory once the daemon has an authoritative
        // ConfState to resume from.
        let combinations: Vec<(
            Vec<&str>,
            Vec<NodeAddress>,
            Vec<&str>,
            BTreeMap<String, String>,
        )> = vec![
            // fresh-founder shape
            (
                vec![],
                vec![],
                vec!["sharedzone"],
                mount("/shared", "sharedzone"),
            ),
            // fresh-joiner shape (row 3)
            (
                vec![],
                vec![cli_peer("100.64.0.21", 2126)],
                vec![],
                BTreeMap::new(),
            ),
            // returning-joiner shape (row 4)
            (vec!["100.64.0.21:2126"], vec![], vec![], BTreeMap::new()),
            // would-be split-brain shape (row 5)
            (
                vec!["100.64.0.21:2126"],
                vec![],
                vec!["sharedzone"],
                mount("/shared", "sharedzone"),
            ),
            // would-be ambiguous shape (row 6)
            (
                vec![],
                vec![cli_peer("100.64.0.21", 2126)],
                vec!["sharedzone"],
                mount("/shared", "sharedzone"),
            ),
        ];
        for (i, (identity, cli, zones, mounts)) in combinations.into_iter().enumerate() {
            let mut cfg = cfg_with(identity, cli, zones, mounts);
            cfg.has_disk_state = true;
            assert!(
                matches!(plan_boot_action(&cfg), BootAction::Resume),
                "combination {i} with has_disk_state=true must return Resume",
            );
        }
    }

    #[test]
    fn row0_disk_state_false_falls_through_to_fresh_matrix() {
        // Complement of the above: the pre-Phase-G rows still fire
        // when has_disk_state=false.  Guard against accidentally
        // making Resume the universal answer.
        let cfg = cfg_with(vec![], vec![], vec![], BTreeMap::new());
        assert_eq!(
            plan_boot_action(&cfg),
            BootAction::StaticFounder {
                zones: Vec::new(),
                mounts: BTreeMap::new(),
            }
        );
    }

    // ── Row 1 ─────────────────────────────────────────────────────────
    #[test]
    fn row1_pure_founder_returns_static_founder() {
        let cfg = cfg_with(
            vec![],
            vec![],
            vec!["sharedzone"],
            mount("/shared", "sharedzone"),
        );
        match plan_boot_action(&cfg) {
            BootAction::StaticFounder { zones, mounts } => {
                assert_eq!(zones, vec!["sharedzone".to_string()]);
                assert_eq!(
                    mounts.get("/shared").map(String::as_str),
                    Some("sharedzone")
                );
            }
            other => panic!("expected StaticFounder, got {other:?}"),
        }
    }

    #[test]
    fn row1_founder_with_only_mounts_and_no_zones_env_still_founds() {
        // NEXUS_FEDERATION_MOUNTS alone (without NEXUS_FEDERATION_ZONES)
        // is treated as founder intent — the existing `bootstrap_static`
        // path in run_daemon fires whenever either env var is set.
        let cfg = cfg_with(vec![], vec![], vec![], mount("/shared", "sharedzone"));
        assert!(matches!(
            plan_boot_action(&cfg),
            BootAction::StaticFounder { .. }
        ));
    }

    // ── Row 2 ─────────────────────────────────────────────────────────
    /// A daemon with nothing declared still founds its root zone — and ONLY
    /// root: no federation zones, no mounts, no peers. Root is the node's own
    /// SOLO raft group, not a federation concept, and the kernel owns it
    /// unconditionally so everything raft-backed (DT_MOUNT, the share
    /// registry, WAL streams, credential records) has a home.
    #[test]
    fn row2_no_peers_no_zones_founds_root_and_nothing_else() {
        let cfg = cfg_with(vec![], vec![], vec![], BTreeMap::new());
        assert_eq!(
            plan_boot_action(&cfg),
            BootAction::StaticFounder {
                zones: Vec::new(),
                mounts: BTreeMap::new(),
            }
        );
        assert!(plan_boot_action(&cfg).needs_root_zone());
    }

    // ── Row 3 ─────────────────────────────────────────────────────────
    #[test]
    fn row3_fresh_joiner_with_cli_peers_returns_join_federation_zones() {
        let cfg = cfg_with(
            vec![],
            vec![cli_peer("100.64.0.21", 2126)],
            vec![],
            BTreeMap::new(),
        );
        match plan_boot_action(&cfg) {
            BootAction::JoinFederationZones {
                peers,
                zones,
                as_learner_per_zone,
                mounts,
            } => {
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].endpoint, "http://100.64.0.21:2126");
                assert!(
                    zones.is_empty(),
                    "phase A joiner path — no zones auto-declared"
                );
                assert!(
                    as_learner_per_zone.is_empty(),
                    "empty zones ⇒ empty as_learner_per_zone",
                );
                assert!(mounts.is_empty());
            }
            other => panic!("expected JoinFederationZones, got {other:?}"),
        }
    }

    // ── Row 4 ─────────────────────────────────────────────────────────
    #[test]
    fn row4_returning_joiner_with_identity_peers_returns_join_federation_zones() {
        let cfg = cfg_with(vec!["100.64.0.21:2126"], vec![], vec![], BTreeMap::new());
        assert!(matches!(
            plan_boot_action(&cfg),
            BootAction::JoinFederationZones { .. }
        ));
    }

    #[test]
    fn row4_returning_joiner_with_identity_and_cli_still_joins() {
        // Identity dominates — CLI-only-not-yet-persisted is fine; the
        // union already lives in `identity_persisted_peers` (rewritten
        // at open_zone_manager).  Both non-empty is the S3 reconnect
        // pattern (identity remembers, CLI widens).
        let cfg = cfg_with(
            vec!["100.64.0.21:2126"],
            vec![cli_peer("100.64.0.22", 2126)],
            vec![],
            BTreeMap::new(),
        );
        assert!(matches!(
            plan_boot_action(&cfg),
            BootAction::JoinFederationZones { .. }
        ));
    }

    // ── Row 5 (existing PR #112 guard) ────────────────────────────────
    #[test]
    fn row5_identity_peers_plus_zones_returns_fail_loud() {
        let cfg = cfg_with(
            vec!["100.64.0.21:2126"],
            vec![],
            vec!["sharedzone"],
            mount("/shared", "sharedzone"),
        );
        match plan_boot_action(&cfg) {
            BootAction::FailLoud { reason, hint } => {
                assert_eq!(reason, REASON_SPLIT_BRAIN_IDENTITY_AND_ZONES);
                assert!(
                    hint.contains("100.64.0.21:2126") && hint.contains("sharedzone"),
                    "hint must include the offending values, got: {hint}",
                );
            }
            other => panic!("expected FailLoud, got {other:?}"),
        }
    }

    #[test]
    fn row5_identity_plus_mounts_only_still_fails_loud() {
        // The federation branch fires when EITHER zones OR mounts is
        // set — the split-brain trap applies to the mounts-only shape
        // too.
        let cfg = cfg_with(
            vec!["100.64.0.21:2126"],
            vec![],
            vec![],
            mount("/shared", "sharedzone"),
        );
        assert!(matches!(
            plan_boot_action(&cfg),
            BootAction::FailLoud { .. }
        ));
    }

    // ── Row 6 (NEW guard) ─────────────────────────────────────────────
    #[test]
    fn row6_fresh_founder_with_cli_peers_returns_fail_loud() {
        let cfg = cfg_with(
            vec![],
            vec![cli_peer("100.64.0.21", 2126)],
            vec!["sharedzone"],
            mount("/shared", "sharedzone"),
        );
        match plan_boot_action(&cfg) {
            BootAction::FailLoud { reason, hint } => {
                assert_eq!(reason, REASON_AMBIGUOUS_FRESH_FOUNDER_WITH_PEERS);
                assert!(
                    hint.contains("100.64.0.21:2126"),
                    "hint must surface the CLI peer: {hint}",
                );
                assert!(
                    hint.contains("sharedzone"),
                    "hint must surface the declared zones: {hint}",
                );
            }
            other => panic!("expected FailLoud, got {other:?}"),
        }
    }

    // ── Precedence: row 5 dominates row 6 when identity is populated ─
    #[test]
    fn row5_precedence_when_both_identity_and_cli_have_peers() {
        // Row 5 (identity + zones) is checked before row 6 (fresh + CLI
        // + zones).  When BOTH conditions match (identity non-empty AND
        // CLI non-empty AND zones set), we report the identity-driven
        // reason — because identity is the persistent signal and the
        // hint's remediation targets it.
        let cfg = cfg_with(
            vec!["100.64.0.21:2126"],
            vec![cli_peer("100.64.0.22", 2126)],
            vec!["sharedzone"],
            BTreeMap::new(),
        );
        match plan_boot_action(&cfg) {
            BootAction::FailLoud { reason, .. } => {
                assert_eq!(reason, REASON_SPLIT_BRAIN_IDENTITY_AND_ZONES);
            }
            other => panic!("expected FailLoud, got {other:?}"),
        }
    }

    // NOTE: no "row 1 with CLI peers" test — that shape (empty identity
    // + non-empty CLI + zones set) is caught by row 6 as FailLoud.

    // ── Phase B: identity.zones seeds the joiner path ────────────────
    #[test]
    fn local_root_has_no_remote_membership_to_recover() {
        let mut cfg = BootConfig {
            identity_zones: vec![identity_zone(contracts::ROOT_ZONE_ID)],
            ..cfg_with(vec![], vec![], vec![], BTreeMap::new())
        };
        assert_eq!(
            plan_boot_action(&cfg),
            BootAction::StaticFounder {
                zones: vec![],
                mounts: BTreeMap::new()
            }
        );
        cfg.identity_persisted_peers.push("127.0.0.1:2126".into());
        let BootAction::JoinFederationZones {
            zones,
            as_learner_per_zone,
            ..
        } = plan_boot_action(&cfg)
        else {
            panic!("a seed without a named zone should start discovery");
        };
        assert!(zones.is_empty() && as_learner_per_zone.is_empty());
    }

    /// The released daemon remembers the home zones it opens. A node that
    /// lost its data directory has another id, and nobody leads the zone of
    /// the lost one: the record asks for no seed and selects no join.
    #[test]
    fn a_remembered_home_zone_selects_no_join() {
        // What the identity file names once the released daemon has opened
        // the data directory of a node with a home zone.
        let home = contracts::home_zone_id(7);
        let mut cfg = cfg_with(vec![], vec![], vec![], BTreeMap::new());
        cfg.identity_zones = [
            contracts::ROOT_ZONE_ID,
            contracts::CONTROL_ZONE_ID,
            "sharedzone",
            home.as_str(),
        ]
        .into_iter()
        .map(identity_zone)
        .collect();

        // Without a seed the node names the zones it cannot rejoin, and its
        // home zone is none of them.
        match plan_boot_action(&cfg) {
            BootAction::FailLoud { reason, hint } => {
                assert_eq!(reason, REASON_ZONES_WITHOUT_SEEDS);
                assert!(
                    hint.contains("sharedzone") && !hint.contains(&home),
                    "{hint}"
                );
            }
            other => panic!("expected FailLoud, got {other:?}"),
        }

        // With one it rejoins them, and its home zone is none of them.
        cfg.identity_persisted_peers.push("127.0.0.1:2126".into());
        let BootAction::JoinFederationZones {
            zones,
            as_learner_per_zone,
            ..
        } = plan_boot_action(&cfg)
        else {
            panic!("a seed and a remembered zone should rejoin that zone");
        };
        assert!(
            zones.iter().any(|zone| zone == "sharedzone") && !zones.contains(&home),
            "{zones:?}"
        );
        assert_eq!(as_learner_per_zone, vec![false; zones.len()]);
    }

    #[test]
    fn row4_identity_zones_populate_join_targets() {
        // Returning joiner with identity.peers non-empty AND
        // identity.zones non-empty: JoinFederationZones carries the
        // remembered zone_ids.  Wipe-recovery path.
        let mut cfg = cfg_with(vec!["100.64.0.21:2126"], vec![], vec![], BTreeMap::new());
        cfg.identity_zones = vec![identity_zone("sharedzone"), identity_zone("corp-eng")];
        match plan_boot_action(&cfg) {
            BootAction::JoinFederationZones {
                zones,
                as_learner_per_zone,
                mounts,
                ..
            } => {
                assert_eq!(
                    zones,
                    vec!["sharedzone".to_string(), "corp-eng".to_string()]
                );
                assert_eq!(
                    as_learner_per_zone.len(),
                    zones.len(),
                    "phase H parallel-vec invariant",
                );
                assert!(
                    as_learner_per_zone.iter().all(|b| !b),
                    "both identity zones default Voter role ⇒ voter rejoin",
                );
                assert!(
                    mounts.is_empty(),
                    "a joiner discovers published mounts from its peers"
                );
            }
            other => panic!("expected JoinFederationZones, got {other:?}"),
        }
    }

    #[test]
    fn row4_learner_identity_zone_rejoins_as_learner() {
        // Phase H core promise: a wiped-then-restored learner rejoins
        // as learner (`AddLearnerNode`), not voter.  This is what
        // preserves the 1-voter+N-learners topology under wipe —
        // rejoining as voter would grow the voter set and eventually
        // wedge on the next wipe cycle.
        let mut cfg = cfg_with(vec!["100.64.0.27:2126"], vec![], vec![], BTreeMap::new());
        cfg.identity_zones = vec![IdentityZone {
            zone_id: "sharedzone".to_string(),
            as_role: crate::identity::IdentityZoneRole::Learner,
        }];
        match plan_boot_action(&cfg) {
            BootAction::JoinFederationZones {
                zones,
                as_learner_per_zone,
                ..
            } => {
                assert_eq!(zones, vec!["sharedzone".to_string()]);
                assert_eq!(
                    as_learner_per_zone,
                    vec![true],
                    "learner role in identity.json must dispatch AddLearnerNode",
                );
            }
            other => panic!("expected JoinFederationZones, got {other:?}"),
        }
    }

    #[test]
    fn row4_voter_identity_zone_rejoins_as_voter() {
        // Auto-recovery regression: a node whose persisted role INTENT for a
        // zone is Voter re-drives JoinZone AS A VOTER on resume
        // (as_learner=false). This is what makes a promoted voter self-heal
        // across reboots — and, because `identity` now persists the durable
        // intent rather than the ephemeral achieved role, a node interrupted
        // mid-promote (transiently a learner) still resumes toward voter
        // instead of being stranded as a permanent learner. The leader's
        // learner-then-promote makes re-driving as voter safe (adds a
        // learner, promotes only once caught up). Validated live cross-machine
        // (Mac reboot → still voter); this pins it in CI.
        let mut cfg = cfg_with(vec!["100.64.0.27:2126"], vec![], vec![], BTreeMap::new());
        cfg.identity_zones = vec![IdentityZone {
            zone_id: "sharedzone".to_string(),
            as_role: crate::identity::IdentityZoneRole::Voter,
        }];
        match plan_boot_action(&cfg) {
            BootAction::JoinFederationZones {
                zones,
                as_learner_per_zone,
                ..
            } => {
                assert_eq!(zones, vec!["sharedzone".to_string()]);
                assert_eq!(
                    as_learner_per_zone,
                    vec![false],
                    "voter role intent in identity.json must re-drive JoinZone as a voter",
                );
            }
            other => panic!("expected JoinFederationZones, got {other:?}"),
        }
    }

    #[test]
    fn row4_empty_identity_zones_stays_noop_joiner() {
        // Returning joiner but identity.zones empty (a v1 identity
        // survived without ever seeing a ConfChange apply, e.g. a
        // node that never fully joined): dispatch stays a no-op with
        // empty zones — the operator can still use the offline
        // `nexusd-cluster join` sidecar.
        let cfg = cfg_with(vec!["100.64.0.21:2126"], vec![], vec![], BTreeMap::new());
        // identity_zones intentionally left empty
        match plan_boot_action(&cfg) {
            BootAction::JoinFederationZones {
                zones,
                as_learner_per_zone,
                ..
            } => {
                assert!(zones.is_empty(), "no identity.zones => no auto-join list");
                assert!(as_learner_per_zone.is_empty());
            }
            other => panic!("expected JoinFederationZones, got {other:?}"),
        }
    }

    #[test]
    fn row7_identity_zones_without_a_seed_fail_loud() {
        // A wiped node that remembers zones but knows no seed address has
        // no way to reach their members; founding them again would split
        // the zones.
        let mut cfg = cfg_with(vec![], vec![], vec![], BTreeMap::new());
        cfg.identity_zones = vec![identity_zone("sharedzone")];
        match plan_boot_action(&cfg) {
            BootAction::FailLoud { reason, hint } => {
                assert_eq!(reason, REASON_ZONES_WITHOUT_SEEDS);
                assert!(
                    hint.contains("sharedzone") && hint.contains("--peers"),
                    "{hint}"
                );
            }
            other => panic!("expected FailLoud, got {other:?}"),
        }
        // A seed from either source rejoins instead.
        let mut cli = cfg_with(
            vec![],
            vec![cli_peer("nexus-1", 2126)],
            vec![],
            BTreeMap::new(),
        );
        cli.identity_zones = vec![identity_zone("sharedzone")];
        assert!(matches!(
            plan_boot_action(&cli),
            BootAction::JoinFederationZones { .. }
        ));
    }

    #[test]
    fn row5_identity_zones_do_not_override_split_brain_guard() {
        // A row-5 misconfig (identity.peers non-empty + zones set) MUST
        // still fail loud even when identity.zones is also populated.
        // Belt-and-suspenders: split-brain trap dominates.
        let mut cfg = cfg_with(
            vec!["100.64.0.21:2126"],
            vec![],
            vec!["sharedzone"],
            mount("/shared", "sharedzone"),
        );
        cfg.identity_zones = vec![identity_zone("sharedzone")];
        assert!(matches!(
            plan_boot_action(&cfg),
            BootAction::FailLoud { .. }
        ));
    }
    // ── The root zone is unconditional ───────────────────────────────

    /// Every boot that is not aborting bootstraps root. This is what lets
    /// anything raft-backed exist without the operator having declared
    /// federation — credential records above all, since a rootless daemon
    /// would leave them with nowhere to live and every credential would
    /// silently resolve to nobody.
    #[test]
    fn every_non_aborting_boot_needs_root() {
        let bare = plan_boot_action(&cfg_with(vec![], vec![], vec![], BTreeMap::new()));
        assert!(
            bare.needs_root_zone(),
            "a bare daemon still owns its root zone"
        );

        let founder = plan_boot_action(&cfg_with(vec![], vec![], vec!["z"], BTreeMap::new()));
        assert!(founder.needs_root_zone());

        let joiner = plan_boot_action(&cfg_with(
            vec!["10.0.0.1:2126"],
            vec![],
            vec![],
            BTreeMap::new(),
        ));
        assert!(joiner.needs_root_zone());

        let mut resume_cfg = cfg_with(vec![], vec![], vec![], BTreeMap::new());
        resume_cfg.has_disk_state = true;
        assert!(plan_boot_action(&resume_cfg).needs_root_zone());
    }

    /// An aborting boot bootstraps nothing — a misconfiguration must not be
    /// papered over by founding a zone on the way out.
    #[test]
    fn an_aborting_boot_bootstraps_nothing() {
        let split_brain = plan_boot_action(&cfg_with(
            vec!["10.0.0.1:2126"],
            vec![],
            vec!["sharedzone"],
            BTreeMap::new(),
        ));
        assert!(matches!(split_brain, BootAction::FailLoud { .. }));
        assert!(!split_brain.needs_root_zone());
    }
}
