//! Small runtime observations shared by engine and host adapters.
//!
//! These values describe work, not durable Agent identity, liveness inferred
//! from output, or permission to control a runtime. Hosts own instance routing
//! and observation freshness separately from the engine's foreground state.

use crate::{resolve_agent_owner, resolve_agent_zone, AgentContextError, OperationContext};
use serde::{Deserialize, Serialize};

/// The outstanding human request that owns foreground input.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputReason {
    Permission,
    Question,
}

/// Foreground work is independent of background tasks and other tool workers.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "state", content = "waiting_for", rename_all = "snake_case")]
pub enum ForegroundState {
    Idle,
    Running,
    AwaitingInput(InputReason),
}

/// Counts from the engine's existing task registry, without task output.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackgroundTaskSummary {
    pub terminals: usize,
    pub agents: usize,
    pub execution_unconfirmed: usize,
    pub tool_operations: usize,
}

/// One engine snapshot. Availability and freshness belong to its runtime host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeStatus {
    pub foreground: ForegroundState,
    pub background: BackgroundTaskSummary,
}

/// A host-scoped registration, distinct from a reusable PID or durable SID.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeInstanceId {
    pub registry_id: String,
    pub pid: String,
    pub incarnation: String,
}

/// Engine-owned metadata. A SID can belong to several running instances.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeIdentity {
    pub session_id: Option<String>,
    /// Diagnostic OS PID, never a process-control grant or instance identity.
    pub os_pid: Option<u32>,
}

/// Engine facts have no publication clock. The owning host supplies ordering.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeFacts {
    pub identity: RuntimeIdentity,
    pub status: RuntimeStatus,
}

/// A host's monotonic observation revision; never compare across instances.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeStatusUpdate {
    pub revision: u64,
    pub identity: RuntimeIdentity,
    pub status: RuntimeStatus,
}

impl RuntimeStatusUpdate {
    #[must_use]
    pub fn from_facts(revision: u64, facts: RuntimeFacts) -> Self {
        let RuntimeFacts { identity, status } = facts;
        Self {
            revision,
            identity,
            status,
        }
    }

    #[must_use]
    pub fn into_facts(self) -> RuntimeFacts {
        let Self {
            revision: _,
            identity,
            status,
        } = self;
        RuntimeFacts { identity, status }
    }
}

/// A host may know an instance without having a current engine observation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAvailability {
    Fresh,
    Stale,
    Unsupported,
    Unavailable,
}

/// Attendance and engine facts expire independently. Silence never proves exit.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePresence {
    Online,
    Unknown,
}

/// A host's observation of one instance; unavailable state is never called idle.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeObservation {
    pub instance: RuntimeInstanceId,
    pub agent_id: String,
    pub presence: RuntimePresence,
    pub last_seen_age_ms: Option<u64>,
    pub availability: RuntimeAvailability,
    pub age_ms: Option<u64>,
    pub update: Option<RuntimeStatusUpdate>,
}

/// Exact authorized scope of a node-local enumeration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeInventoryScope {
    pub registry_id: String,
    pub owner_id: Option<String>,
    pub zone_id: String,
    pub complete: bool,
}

/// A node-local inventory contains facts and its exact authorized scope.
/// Cross-node routing belongs to the owning host directory adapter.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeInventory {
    pub version: u32,
    pub scope: RuntimeInventoryScope,
    pub instances: Vec<RuntimeObservation>,
}

/// External attendance creates no filesystem, tenancy or process-control grant.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRuntimeRequest {
    pub name: String,
    pub connection_id: String,
    /// Idempotent admission intent, distinct from the reusable logical PID.
    pub registration_id: String,
    pub owner_id: Option<String>,
    pub zone_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeInstanceRequest {
    pub instance: RuntimeInstanceId,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRuntimeRequest {
    pub instance: RuntimeInstanceId,
    pub update: RuntimeStatusUpdate,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListRuntimesRequest {
    pub owner_id: Option<String>,
    pub zone_id: Option<String>,
}

/// The caller's authorized attendance scope, shared by local and federated reads.
pub fn resolve_runtime_scope(
    ctx: &OperationContext,
    request: &ListRuntimesRequest,
) -> Result<(Option<String>, String), AgentContextError> {
    let zone = resolve_runtime_zone(ctx, request.zone_id.as_deref())?;
    // Runtime work is owner-private metadata, not a filesystem or tenancy grant.
    let owner = if ctx.is_admin || ctx.is_system {
        request.owner_id.clone()
    } else {
        Some(resolve_agent_owner(ctx, request.owner_id.as_deref())?)
    };
    Ok((owner, zone))
}

/// The zone whose runtimes the caller may read: its own, or one it is granted.
/// A foreign trust domain reads none.
pub fn resolve_runtime_zone(
    ctx: &OperationContext,
    requested: Option<&str>,
) -> Result<String, AgentContextError> {
    if ctx.trust_domain.is_some() && !ctx.is_admin && !ctx.is_system {
        return Err(AgentContextError::PermissionDenied(
            "foreign runtime scope is not authorized".into(),
        ));
    }
    match requested {
        Some(zone) if zone != ctx.zone_id => resolve_agent_zone(ctx, Some(zone)),
        _ => Ok(ctx.zone_id.clone()),
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceRequest {
    pub zone_id: Option<String>,
}

/// What one word says about an Agent. An Agent can run as several instances;
/// the first of these that holds for any of them is the Agent's state, so a
/// sender learns that someone has to act before it waits for an answer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentPresenceState {
    /// A person has to approve or answer something.
    WaitingForUser,
    Running,
    Idle,
    /// Attending, with no current report of its work.
    Online,
    /// Attendance expired without proof of an exit.
    Unknown,
}

impl From<&RuntimeObservation> for AgentPresenceState {
    fn from(observation: &RuntimeObservation) -> Self {
        if observation.presence == RuntimePresence::Unknown {
            return Self::Unknown;
        }
        match &observation.update {
            Some(update) if observation.availability == RuntimeAvailability::Fresh => {
                match update.status.foreground {
                    ForegroundState::AwaitingInput(_) => Self::WaitingForUser,
                    ForegroundState::Running => Self::Running,
                    ForegroundState::Idle => Self::Idle,
                }
            }
            _ => Self::Online,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPresence {
    pub name: String,
    pub state: AgentPresenceState,
}

/// The Agents of a zone that have a registered instance. Every member of the
/// zone may read it, as it may list the zone's Agents; it carries a name and
/// one word, and nothing of the work, its session or its node.
///
/// An Agent absent from `agents` is offline if the answer is `complete`. If it
/// is not, a node that holds the Agent may not have been heard.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ZonePresence {
    pub version: u32,
    pub zone_id: String,
    /// Every member of the zone answered, and the membership held meanwhile.
    pub complete: bool,
    pub agents: Vec<AgentPresence>,
}

impl ZonePresence {
    pub const VERSION: u32 = 2;

    /// One row per Agent in these inventories, sorted by name.
    pub fn merge<'a>(
        zone_id: String,
        complete: bool,
        inventories: impl IntoIterator<Item = &'a RuntimeInventory>,
    ) -> Self {
        let mut states = std::collections::BTreeMap::<&str, AgentPresenceState>::new();
        for observation in inventories.into_iter().flat_map(|each| &each.instances) {
            let state = AgentPresenceState::from(observation);
            states
                .entry(&observation.agent_id)
                .and_modify(|known| *known = state.min(*known))
                .or_insert(state);
        }
        Self {
            version: Self::VERSION,
            zone_id,
            complete,
            agents: states
                .into_iter()
                .map(|(name, state)| AgentPresence {
                    name: name.to_owned(),
                    state,
                })
                .collect(),
        }
    }
}

/// One non-owning engine reader. Neither transcript storage nor task output is retained.
pub type RuntimeStatusSource = std::sync::Arc<dyn Fn() -> Option<RuntimeFacts> + Send + Sync>;

/// Host policy supplies routing and exact-instance ownership; engines supply facts.
/// Binding must not wait for a network connection or create another model runtime.
pub trait RuntimeObservationHost: Send + Sync + std::fmt::Debug {
    fn bind(&self, source: RuntimeStatusSource) -> Option<Box<dyn Send>>;
    fn instance(&self) -> Option<RuntimeInstanceId>;
    fn zone_presence(&self) -> Result<ZonePresence, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(
        agent: &str,
        presence: RuntimePresence,
        availability: RuntimeAvailability,
        foreground: Option<ForegroundState>,
    ) -> RuntimeObservation {
        RuntimeObservation {
            instance: RuntimeInstanceId {
                registry_id: "registry".into(),
                pid: "pid".into(),
                incarnation: "1".into(),
            },
            agent_id: agent.into(),
            presence,
            last_seen_age_ms: None,
            availability,
            age_ms: None,
            update: foreground.map(|foreground| RuntimeStatusUpdate {
                revision: 1,
                identity: RuntimeIdentity {
                    session_id: None,
                    os_pid: None,
                },
                status: RuntimeStatus {
                    foreground,
                    background: BackgroundTaskSummary::default(),
                },
            }),
        }
    }

    fn states(instances: Vec<RuntimeObservation>) -> Vec<(String, AgentPresenceState)> {
        let inventory = RuntimeInventory {
            version: 1,
            scope: RuntimeInventoryScope {
                registry_id: "registry".into(),
                owner_id: None,
                zone_id: "zone".into(),
                complete: true,
            },
            instances,
        };
        ZonePresence::merge("zone".into(), true, [&inventory])
            .agents
            .into_iter()
            .map(|agent| (agent.name, agent.state))
            .collect()
    }

    #[test]
    fn only_a_fresh_report_says_what_an_attending_agent_does() {
        use AgentPresenceState as State;
        use RuntimeAvailability::{Fresh, Stale, Unavailable, Unsupported};
        use RuntimePresence::{Online, Unknown};
        let running = Some(ForegroundState::Running);
        for (presence, availability, foreground, expected) in [
            (Online, Fresh, running, State::Running),
            (Online, Fresh, Some(ForegroundState::Idle), State::Idle),
            (
                Online,
                Fresh,
                Some(ForegroundState::AwaitingInput(InputReason::Permission)),
                State::WaitingForUser,
            ),
            (
                Online,
                Fresh,
                Some(ForegroundState::AwaitingInput(InputReason::Question)),
                State::WaitingForUser,
            ),
            (Online, Stale, running, State::Online),
            (Online, Stale, None, State::Online),
            (Online, Unsupported, None, State::Online),
            (Online, Unavailable, None, State::Online),
            (Unknown, Fresh, running, State::Unknown),
            (Unknown, Stale, None, State::Unknown),
        ] {
            assert_eq!(
                states(vec![observed("a", presence, availability, foreground)]),
                [("a".to_owned(), expected)],
                "{presence:?} {availability:?} {foreground:?}"
            );
        }
    }

    /// Whatever order its instances come in, an Agent has one row, and the
    /// state that calls for the most attention.
    #[test]
    fn an_agents_instances_make_one_row() {
        use AgentPresenceState as State;
        use RuntimeAvailability::{Fresh, Stale, Unsupported};
        use RuntimePresence::{Online, Unknown};
        let by_rank = [
            (
                observed(
                    "b",
                    Online,
                    Fresh,
                    Some(ForegroundState::AwaitingInput(InputReason::Question)),
                ),
                State::WaitingForUser,
            ),
            (
                observed("b", Online, Fresh, Some(ForegroundState::Running)),
                State::Running,
            ),
            (
                observed("b", Online, Fresh, Some(ForegroundState::Idle)),
                State::Idle,
            ),
            (observed("b", Online, Unsupported, None), State::Online),
            (observed("b", Unknown, Stale, None), State::Unknown),
        ];
        for first in 0..by_rank.len() {
            let mut instances: Vec<_> = by_rank[first..]
                .iter()
                .map(|(instance, _)| instance.clone())
                .collect();
            instances.push(observed("a", Online, Unsupported, None));
            let expected = [
                ("a".to_owned(), State::Online),
                ("b".to_owned(), by_rank[first].1),
            ];
            assert_eq!(states(instances.clone()), expected);
            instances.reverse();
            assert_eq!(states(instances), expected);
        }
    }

    #[test]
    fn the_words_on_the_wire() {
        let presence = ZonePresence {
            version: ZonePresence::VERSION,
            zone_id: "zone".into(),
            complete: false,
            agents: [
                AgentPresenceState::WaitingForUser,
                AgentPresenceState::Running,
                AgentPresenceState::Idle,
                AgentPresenceState::Online,
                AgentPresenceState::Unknown,
            ]
            .into_iter()
            .map(|state| AgentPresence {
                name: "a".into(),
                state,
            })
            .collect(),
        };
        let wire = serde_json::to_value(&presence).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({
                "version": 2,
                "zone_id": "zone",
                "complete": false,
                "agents": [
                    {"name": "a", "state": "waiting_for_user"},
                    {"name": "a", "state": "running"},
                    {"name": "a", "state": "idle"},
                    {"name": "a", "state": "online"},
                    {"name": "a", "state": "unknown"},
                ],
            })
        );
        assert_eq!(
            serde_json::from_value::<ZonePresence>(wire).unwrap(),
            presence
        );
    }
}
