//! A controller may borrow a terminal's conversation. It never adopts the
//! terminal's registration. Only an unredeemed request lives in this table;
//! accepted channels use the same hosted-session slot and ACP transport as
//! every other host. No private request data enters runtime inventory.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use a2a::session::{SessionEndpoint, LIVE_SESSION_PROTOCOL};
use contracts::local_host::LocalHostOffer;
use contracts::runtime_status::{RuntimeAvailability, RuntimeInstanceId, RuntimeStatusUpdate};
use contracts::{OperationContext, RustCallError};
use kernel::core::agents::registry::{AgentDescriptor, AgentInstance, AgentKind};
use kernel::kernel::syscall::KernelSyscall;
use parking_lot::Mutex;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::{
    session_transport::SessionTransport, HostedSessions, ManagedAgentService, ProcessLaunch,
};

/// Cluster assemblies supply a dedicated namespace of the credential
/// authority. Reads are linearizable. A failed write is never a receipt.
pub trait ControlGrants: Send + Sync {
    fn granted(&self, key: &str) -> Result<bool, String>;
    fn set(&self, key: &str, allow: bool) -> Result<(), String>;
}

fn grant_key(desc: &AgentDescriptor, actor: &str, sid: &str) -> String {
    json!([
        "control",
        desc.owner_id,
        desc.zone_id,
        desc.name,
        actor,
        sid
    ])
    .to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocation {
    instance: RuntimeInstanceId,
    registration_id: String,
    session_id: String,
    controller: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum Consent {
    #[default]
    Once,
    Remember,
    Automatic,
}

const REQUEST_TTL: Duration = Duration::from_secs(90);
const MAX_PENDING: usize = 256;

#[derive(Default)]
pub(super) struct Requests {
    pending: Mutex<HashMap<Uuid, Pending>>,
    // Serialize the final local decision with a revoke. Neither the pending
    // map nor a host/registry guard is held across replicated store I/O.
    decisions: Mutex<()>,
}

struct Pending {
    endpoint: SessionEndpoint,
    session_id: String,
    expires: Instant,
    preparing: bool,
    preauthorized: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    instance: RuntimeInstanceId,
    session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    instance: RuntimeInstanceId,
    registration_id: String,
    update: RuntimeStatusUpdate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    instance: RuntimeInstanceId,
    request_id: String,
    registration_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    instance: RuntimeInstanceId,
    registration_id: String,
    request_id: String,
    local_host: Option<LocalHostOffer>,
    #[serde(default)]
    consent: Consent,
}

fn denied() -> RustCallError {
    RustCallError::PermissionDenied("runtime control requires the current instance, conversation and authenticated participants".into())
}

fn parse<T: DeserializeOwned>(payload: &[u8]) -> Result<T, RustCallError> {
    serde_json::from_slice(payload).map_err(|e| RustCallError::InvalidArgument(e.to_string()))
}

/// Match both generations. An old supervisor can finish after a later attach.
pub(super) fn release(
    hosts: &HostedSessions,
    pid: &str,
    instance: &AgentInstance,
    channel: &str,
) -> bool {
    let removed = hosts.remove_if(pid, |_, host| {
        if host.instance.incarnation() != instance.incarnation() {
            return false;
        }
        let Some(transport) = &host.transport else {
            return false;
        };
        if transport.borrowed.is_none() || transport.endpoint().channel_id != channel {
            return false;
        }
        if let Some(live) = transport.live() {
            live.retire();
        }
        true
    });
    if let Some((_, host)) = removed {
        host.handle.abort();
        return true;
    }
    false
}

impl<K: KernelSyscall> ManagedAgentService<K> {
    pub(super) fn runtime_control(
        &self,
        ctx: &OperationContext,
        method: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, RustCallError> {
        let actor = ctx
            .agent_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or_else(denied)?;
        if ctx.trust_domain.is_some() || ctx.user_id.is_empty() || ctx.zone_id.is_empty() {
            return Err(denied());
        }
        let target = |id: &RuntimeInstanceId, registration: Option<&str>| {
            let (instance, desc) = self
                .agent_registry
                .get_runtime_instance(id)
                .ok_or_else(denied)?;
            if desc.kind != AgentKind::Unmanaged
                || desc.state.is_terminal()
                || desc.owner_id != ctx.user_id
                || desc.zone_id != ctx.zone_id
            {
                return Err(denied());
            }
            match registration {
                Some(proof)
                    if desc.name == actor
                        && self
                            .agent_registry
                            .owns_runtime_registration(&instance, proof) => {}
                None if desc.name != actor => {}
                _ => return Err(denied()),
            }
            Ok((instance, desc))
        };
        let result = match method {
            "publish_runtime_v1" => {
                let req: Publication = parse(payload)?;
                let (instance, desc) = target(&req.instance, Some(&req.registration_id))?;
                let sid = req.update.identity.session_id.clone();
                if !self
                    .agent_registry
                    .publish_runtime_status(&instance, req.update)
                    .map_err(|e| RustCallError::InvalidArgument(e.to_string()))?
                {
                    return Err(denied());
                }
                self.notice(&instance, &desc, sid.as_deref())
            }
            "request_control_v1" => {
                let req: Request = parse(payload)?;
                let (instance, desc) = target(&req.instance, None)?;
                self.request_control(&instance, &desc, actor, req.session_id)?
            }
            "respond_control_v1" => {
                let req: Response = parse(payload)?;
                let (instance, desc) = target(&req.instance, Some(&req.registration_id))?;
                self.respond_control(instance, &desc, req)?
            }
            "revoke_control_v1" => {
                let req: Revocation = parse(payload)?;
                let (instance, desc) = target(&req.instance, Some(&req.registration_id))?;
                if !self.current_conversation(&instance, &req.session_id) {
                    return Err(denied());
                }
                let _decision = self.control_requests.decisions.lock();
                // Cut local delivery even if the authority cannot confirm
                // deletion. Never report success for an uncertain write.
                self.control_requests.pending.lock().retain(|id, p| {
                    *id != instance.incarnation() || p.endpoint.controller != req.controller
                });
                let channel = self.spawn_handles.get(&desc.pid).and_then(|host| {
                    let transport = host.transport.as_ref()?;
                    (transport.borrowed.as_ref()?.session_id == req.session_id
                        && transport.endpoint().controller == req.controller)
                        .then(|| transport.endpoint().channel_id.clone())
                });
                if let Some(channel) = channel {
                    release(&self.spawn_handles, &desc.pid, &instance, &channel);
                }
                if let Some(store) = &self.control_grants {
                    let key = grant_key(&desc, &req.controller, &req.session_id);
                    store.set(&key, false).map_err(RustCallError::Internal)?;
                }
                json!({"revoked":true})
            }
            "control_status_v1" | "detach_control_v1" => {
                let req: Ticket = parse(payload)?;
                let (instance, desc) = target(&req.instance, req.registration_id.as_deref())?;
                self.control_ticket(&instance, &desc, actor, &req, method == "detach_control_v1")?
            }
            _ => unreachable!("selected control method"),
        };
        serde_json::to_vec(&result).map_err(|e| RustCallError::Internal(e.to_string()))
    }

    fn current_conversation(&self, instance: &AgentInstance, sid: &str) -> bool {
        self.agent_registry
            .runtime_observation(instance)
            .is_some_and(|obs| {
                obs.availability == RuntimeAvailability::Fresh
                    && obs
                        .update
                        .is_some_and(|u| u.identity.session_id.as_deref() == Some(sid))
            })
    }

    fn notice(&self, instance: &AgentInstance, desc: &AgentDescriptor, sid: Option<&str>) -> Value {
        let expired_channel = self.spawn_handles.get(&desc.pid).and_then(|host| {
            let transport = host.transport.as_ref()?;
            let grant = transport.borrowed.as_ref()?;
            (Some(grant.session_id.as_str()) != sid)
                .then(|| transport.endpoint().channel_id.clone())
        });
        if let Some(channel) = expired_channel {
            release(&self.spawn_handles, &desc.pid, instance, &channel);
        }
        let mut requests = self.control_requests.pending.lock();
        let key = instance.incarnation();
        let Some(pending) = requests.get(&key) else {
            return Value::Null;
        };
        if pending.expires <= Instant::now() || Some(pending.session_id.as_str()) != sid {
            requests.remove(&key);
            return Value::Null;
        }
        if pending.preparing {
            return Value::Null;
        }
        json!({"request_id":pending.endpoint.channel_id, "controller":pending.endpoint.controller,
               "can_remember":self.control_grants.is_some(), "preauthorized":pending.preauthorized,
               "owner_id":desc.owner_id, "zone_id":desc.zone_id, "session_id":pending.session_id,
               "remaining_ms":pending.expires.saturating_duration_since(Instant::now()).as_millis()})
    }

    fn request_control(
        &self,
        instance: &AgentInstance,
        desc: &AgentDescriptor,
        actor: &str,
        sid: String,
    ) -> Result<Value, RustCallError> {
        if self.raw_spawn.is_none()
            || !super::valid_durable_id(&sid)
            || !self.current_conversation(instance, &sid)
        {
            return Err(denied());
        }
        let preauthorized = self
            .control_grants
            .as_ref()
            .map(|store| store.granted(&grant_key(desc, actor, &sid)))
            .transpose()
            .map_err(RustCallError::Internal)?
            .unwrap_or(false);
        let mut requests = self.control_requests.pending.lock();
        let now = Instant::now();
        requests.retain(|_, pending| pending.expires > now);
        if self.spawn_handles.contains_key(&desc.pid) {
            return Err(denied());
        }
        if let Some(pending) = requests.get(&instance.incarnation()) {
            if pending.endpoint.controller != actor || pending.session_id != sid {
                return Err(denied());
            }
            return Ok(json!({"request_id":pending.endpoint.channel_id}));
        }
        if requests.len() >= MAX_PENDING {
            return Err(RustCallError::InvalidArgument(
                "too many pending control requests".into(),
            ));
        }
        let channel = Uuid::new_v4().to_string();
        let endpoint =
            super::session_endpoint(&desc.name, actor, LIVE_SESSION_PROTOCOL, channel.clone())
                .map_err(RustCallError::InvalidArgument)?;
        requests.insert(
            instance.incarnation(),
            Pending {
                endpoint,
                session_id: sid,
                expires: now + REQUEST_TTL,
                preparing: false,
                preauthorized,
            },
        );
        Ok(json!({"request_id":channel}))
    }

    fn respond_control(
        &self,
        instance: AgentInstance,
        desc: &AgentDescriptor,
        req: Response,
    ) -> Result<Value, RustCallError> {
        let key = instance.incarnation();
        let (offer, endpoint, sid) = {
            let mut requests = self.control_requests.pending.lock();
            let pending = requests
                .get_mut(&key)
                .filter(|p| {
                    !p.preparing
                        && p.expires > Instant::now()
                        && p.endpoint.channel_id == req.request_id
                })
                .ok_or_else(denied)?;
            let Some(offer) = req.local_host else {
                requests.remove(&key);
                return Ok(Value::Null);
            };
            if matches!(req.consent, Consent::Automatic) && !pending.preauthorized {
                return Err(denied());
            }
            pending.preparing = true;
            (offer, pending.endpoint.clone(), pending.session_id.clone())
        };
        // Hold no service or registry lock across the one-use local handshake.
        // The channel stays inaccessible until the same ticket is consumed
        // AND the terminal reports readiness for exactly this conversation.
        let transport = SessionTransport::borrow_runtime(endpoint.clone(), desc, sid.clone());
        let grant = Arc::clone(transport.borrowed.as_ref().expect("borrowed transport"));
        let result = (|| {
            let prepared = self
                .raw_spawn
                .as_ref()
                .ok_or_else(denied)?
                .prepare(ProcessLaunch::Local(offer), None)
                .map_err(RustCallError::InvalidArgument)?;
            if !self.current_conversation(&instance, &sid) {
                return Err(denied());
            }
            prepared
                .attach(desc, instance.clone(), transport, Arc::new(|_, _| {}))
                .map_err(RustCallError::InvalidArgument)
        })();
        // A revoke completed during the host handshake invalidates this ticket.
        // If we already claimed it, a concurrent revoke must follow our write.
        let _decision =
            (!matches!(req.consent, Consent::Once)).then(|| self.control_requests.decisions.lock());
        let accepted = {
            let mut requests = self.control_requests.pending.lock();
            let current = requests
                .get(&key)
                .is_some_and(|p| p.endpoint.channel_id == req.request_id);
            let pending = current.then(|| requests.remove(&key)).flatten();
            result.is_ok()
                && pending.is_some_and(|p| p.expires > Instant::now())
                && self.current_conversation(&instance, &sid)
        };
        if !accepted {
            release(&self.spawn_handles, &desc.pid, &instance, &req.request_id);
            result?;
            return Err(denied());
        }
        if !matches!(req.consent, Consent::Once) {
            let key = grant_key(desc, &endpoint.controller, &sid);
            let auth = self
                .control_grants
                .as_ref()
                .ok_or_else(denied)
                .and_then(|store| {
                    if matches!(req.consent, Consent::Remember) {
                        return store.set(&key, true).map_err(RustCallError::Internal);
                    }
                    // The notice can predate a revocation on another cluster node.
                    store
                        .granted(&key)
                        .map_err(RustCallError::Internal)?
                        .then_some(())
                        .ok_or_else(denied)
                });
            if let Err(error) = auth {
                release(&self.spawn_handles, &desc.pid, &instance, &req.request_id);
                return Err(error);
            }
        }
        grant.admit();
        Ok(json!({"session_id":desc.pid,"session_endpoint":endpoint}))
    }

    fn control_ticket(
        &self,
        instance: &AgentInstance,
        desc: &AgentDescriptor,
        actor: &str,
        req: &Ticket,
        detach: bool,
    ) -> Result<Value, RustCallError> {
        let authorized = |endpoint: &SessionEndpoint| {
            endpoint.channel_id == req.request_id
                && (req.registration_id.is_some() || actor == endpoint.controller)
        };
        {
            let mut requests = self.control_requests.pending.lock();
            let key = instance.incarnation();
            if let Some(p) = requests.get(&key).filter(|p| authorized(&p.endpoint)) {
                if !detach && p.expires > Instant::now() {
                    return Ok(json!({"state":"pending"}));
                }
                requests.remove(&key);
                return Ok(json!({"state":"closed"}));
            }
        }
        if let Some(host) = self.spawn_handles.get(&desc.pid) {
            if host.instance.incarnation() != instance.incarnation() {
                return Err(denied());
            }
            let transport = host.transport.as_ref().ok_or_else(denied)?;
            let grant = transport.borrowed.as_ref().ok_or_else(denied)?;
            if !authorized(transport.endpoint()) {
                return if detach {
                    Err(denied())
                } else {
                    Ok(json!({"state":"closed"}))
                };
            }
            if detach {
                drop(host);
                release(&self.spawn_handles, &desc.pid, instance, &req.request_id);
            } else if grant.ready() {
                return Ok(
                    json!({"state":"ready","session_endpoint":transport.endpoint(),"session_id":desc.pid,"durable_session_id":grant.session_id}),
                );
            } else {
                return Ok(json!({"state":"pending"}));
            }
        }
        Ok(json!({"state":"closed"}))
    }
}
