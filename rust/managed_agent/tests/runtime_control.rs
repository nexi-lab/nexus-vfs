#![cfg(feature = "subprocess-host")]
//! Authenticate each participant separately against the installed MAS. The
//! real one-use loopback host, readiness handshake, and live channel are used.
use std::sync::Arc;
use std::time::{Duration, Instant};

use contracts::runtime_status::RegisterRuntimeRequest;
use kernel::kernel::{Kernel, OperationContext};
use serde_json::{json, Value};
use subprocess::local_host::LocalHost;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

struct Terminal {
    kernel: Arc<Kernel>,
    instance: Value,
    proof: String,
}

fn principal(owner: &str, zone: &str, actor: &str) -> OperationContext {
    OperationContext::new(owner, zone, false, Some(actor), false)
}

fn agent(name: &str) -> OperationContext {
    principal("owner", "root", name)
}

impl Terminal {
    fn new() -> Self {
        Self::with_service(managed_agent::service_decl())
    }

    fn with_service(service: kernel::kernel::ServiceDecl) -> Self {
        let kernel = Arc::new(Kernel::new());
        (service.install)(&kernel).unwrap();
        let registration = RegisterRuntimeRequest {
            name: "bob".into(),
            connection_id: Uuid::new_v4().to_string(),
            registration_id: Uuid::new_v4().to_string(),
            owner_id: None,
            zone_id: None,
        };
        let registry = kernel.agent_registry();
        let instance = registry
            .register_runtime_instance(&registration, "owner", "root")
            .unwrap();
        let instance = json!(registry.runtime_instance_id(&instance).unwrap());
        let terminal = Self {
            kernel,
            instance,
            proof: registration.registration_id,
        };
        assert!(terminal.publish(1, "original").is_null());
        terminal
    }

    fn call(&self, ctx: &OperationContext, method: &str, body: &Value) -> Result<Value, String> {
        let response = self
            .kernel
            .dispatch_rust_call_ctx(
                ctx,
                "managed_agent",
                method,
                &serde_json::to_vec(body).unwrap(),
            )
            .expect("installed service")
            .map_err(|e| e.to_string())?;
        Ok(serde_json::from_slice(&response).unwrap())
    }

    fn publish(&self, revision: u64, sid: &str) -> Value {
        self.call(
            &agent("bob"),
            "publish_runtime_v1",
            &json!({
                "instance":self.instance,"registration_id":self.proof,
                "update":{"identity":{"os_pid":42,"session_id":sid},"revision":revision,
                  "status":{"foreground":{"state":"idle"},"background":{
                      "agents":0,"terminals":0,"execution_unconfirmed":0,"tool_operations":0}}}
            }),
        )
        .unwrap()
    }

    fn request(&self) -> Value {
        self.request_for("alice", "original")
    }

    fn request_for(&self, actor: &str, sid: &str) -> Value {
        let result = self
            .call(
                &agent(actor),
                "request_control_v1",
                &json!({"instance":self.instance,"session_id":sid}),
            )
            .unwrap();
        json!({"instance":self.instance,"request_id":result["request_id"]})
    }
}

#[derive(Default)]
struct Grants {
    keys: parking_lot::Mutex<std::collections::HashSet<String>>,
}

impl managed_agent::ControlGrants for Grants {
    fn granted(&self, key: &str) -> Result<bool, String> {
        Ok(self.keys.lock().contains(key))
    }

    fn set(&self, key: &str, allow: bool) -> Result<(), String> {
        let mut keys = self.keys.lock();
        if allow {
            keys.insert(key.to_owned());
        } else {
            keys.remove(key);
        }
        Ok(())
    }
}

impl Terminal {
    async fn admit(self: &Arc<Self>, ticket: &Value, consent: &str) -> tokio::net::TcpStream {
        let host = LocalHost::bind().await.unwrap();
        let mut answer = ticket.clone();
        answer["registration_id"] = json!(self.proof);
        answer["local_host"] = json!(host.offer());
        answer["consent"] = json!(consent);
        let responder = Arc::clone(self);
        let admission = tokio::task::spawn_blocking(move || {
            responder
                .call(&agent("bob"), "respond_control_v1", &answer)
                .unwrap()
        });
        let (stream, grant) = host.accept().await.unwrap();
        let admitted = admission.await.unwrap();
        assert_eq!(admitted["session_endpoint"], grant["session_endpoint"]);
        assert_eq!(grant["session_endpoint"]["controller"], "alice");
        assert_eq!(
            grant["session_endpoint"]["channel_id"],
            ticket["request_id"]
        );
        stream
    }

    fn revoke(&self) {
        let req = json!({"instance":self.instance,"registration_id":self.proof,
            "session_id":"original","controller":"alice"});
        assert!(self
            .call(&agent("alice"), "revoke_control_v1", &req)
            .is_err());
        let result = self.call(&agent("bob"), "revoke_control_v1", &req).unwrap();
        assert_eq!(result["revoked"], true);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_same_conversation_and_controller_can_reuse_a_remembered_decision() {
    let store = Arc::new(Grants::default());
    let resume = || {
        Arc::new(Terminal::with_service(
            managed_agent::service_decl_configured(None, None, Some(store.clone())),
        ))
    };
    let t = resume();
    let ticket = t.request();
    assert_eq!(t.publish(2, "original")["preauthorized"], false);
    let mut forged = ticket.clone();
    forged["registration_id"] = json!(t.proof);
    forged["consent"] = json!("automatic");
    forged["local_host"] = json!(LocalHost::bind().await.unwrap().offer());
    assert!(t
        .call(&agent("bob"), "respond_control_v1", &forged)
        .is_err());
    let _stream = t.admit(&ticket, "remember").await;
    t.call(&agent("alice"), "detach_control_v1", &ticket)
        .unwrap();

    let resumed = resume();
    assert_ne!(resumed.instance, t.instance);
    let stranger = resumed.request_for("carol", "original");
    assert_eq!(resumed.publish(2, "original")["preauthorized"], false);
    resumed
        .call(&agent("carol"), "detach_control_v1", &stranger)
        .unwrap();
    assert!(resumed.publish(3, "forked").is_null());
    resumed.request_for("alice", "forked");
    assert_eq!(resumed.publish(4, "forked")["preauthorized"], false);
    assert!(resumed.publish(5, "original").is_null());
    let returning = resumed.request();
    assert_eq!(resumed.publish(6, "original")["preauthorized"], true);
    let _stream = resumed.admit(&returning, "automatic").await;
    resumed.revoke();
    assert_eq!(
        resumed
            .call(&agent("alice"), "control_status_v1", &returning)
            .unwrap()["state"],
        "closed"
    );
    assert!(store.keys.lock().is_empty());
    let fresh = resume();
    fresh.request();
    assert_eq!(fresh.publish(2, "original")["preauthorized"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_during_the_host_handshake_prevents_a_late_remember() {
    let store = Arc::new(Grants::default());
    let t = Arc::new(Terminal::with_service(
        managed_agent::service_decl_configured(None, None, Some(store.clone())),
    ));
    let ticket = t.request();
    let host = LocalHost::bind().await.unwrap();
    let mut answer = ticket.clone();
    answer["registration_id"] = json!(t.proof);
    answer["local_host"] = json!(host.offer());
    answer["consent"] = json!("remember");
    let responder = Arc::clone(&t);
    let decision = tokio::task::spawn_blocking(move || {
        responder.call(&agent("bob"), "respond_control_v1", &answer)
    });
    // Wait for MAS to take the decision. Withhold the host handshake to
    // order the revoke before the in-flight registration can complete.
    let mut revision = 2;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !t.publish(revision, "original").is_null() {
        revision += 1;
        assert!(Instant::now() < deadline);
        tokio::task::yield_now().await;
    }
    t.revoke();
    let (_stream, _) = host.accept().await.unwrap();
    assert!(decision.await.unwrap().is_err());
    assert!(store.keys.lock().is_empty());
    assert_eq!(
        t.call(&agent("alice"), "control_status_v1", &ticket)
            .unwrap()["state"],
        "closed"
    );
    t.request();
    assert_eq!(t.publish(revision + 1, "original")["preauthorized"], false);
}

#[test]
fn only_the_original_host_can_answer_a_live_conversation_request() {
    let t = Terminal::new();
    let ticket = t.request();
    assert_eq!(t.request(), ticket);
    let mut target = json!({"instance":t.instance,"session_id":"original"});
    for ctx in [
        principal("other", "root", "alice"),
        principal("owner", "other", "alice"),
        agent("bob"),
        agent("mallory"),
    ] {
        assert!(t.call(&ctx, "request_control_v1", &target).is_err());
    }
    target["instance"]["incarnation"] = json!(Uuid::new_v4().to_string());
    assert!(t
        .call(&agent("alice"), "request_control_v1", &target)
        .is_err());
    let notice = t.publish(2, "original");
    assert_eq!(notice["controller"], "alice");
    assert_eq!(notice["request_id"], ticket["request_id"]);
    assert!(!notice.to_string().contains(&t.proof));
    let mut answer = ticket.clone();
    answer["registration_id"] = json!("another-connection");
    assert!(t
        .call(&agent("bob"), "respond_control_v1", &answer)
        .is_err());
    answer["registration_id"] = json!(t.proof);
    assert!(t
        .call(&agent("alice"), "respond_control_v1", &answer)
        .is_err());
    t.call(&agent("bob"), "respond_control_v1", &answer)
        .unwrap();
    assert_eq!(
        t.call(&agent("alice"), "control_status_v1", &ticket)
            .unwrap()["state"],
        "closed"
    );
    let next = t.request();
    assert_ne!(next, ticket);
    assert!(t
        .call(&agent("bob"), "respond_control_v1", &answer)
        .is_err());
    assert_eq!(t.publish(3, "original")["request_id"], next["request_id"]);
    assert!(t.publish(4, "replacement").is_null());
    answer["request_id"] = next["request_id"].clone();
    assert!(t
        .call(&agent("bob"), "respond_control_v1", &answer)
        .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_can_detach_and_reconnect_without_retiring_the_terminal() {
    let t = Arc::new(Terminal::new());
    let mut old = None;
    for generation in 0..2 {
        let ticket = t.request();
        let stream = t.admit(&ticket, "once").await;
        let channel = &ticket["request_id"];
        let mut stream = BufReader::new(stream);
        let submit = json!({"session_id":t.instance["pid"],"channel_id":channel,"sequence":1,
            "payload":{"type":"rpc","message":{"jsonrpc":"2.0","method":"initialize","id":generation}}});
        assert!(t
            .call(&agent("alice"), "session_submit_v1", &submit)
            .is_err());
        stream.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"_nexus/host_ready\",\"params\":{\"session_id\":\"original\"}}\n").await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while t
            .call(&agent("alice"), "control_status_v1", &ticket)
            .unwrap()["state"]
            != "ready"
        {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if let Some(previous) = old {
            assert!(t
                .call(&agent("alice"), "session_submit_v1", &previous)
                .is_err());
        }
        assert!(t
            .call(&agent("mallory"), "session_submit_v1", &submit)
            .is_err());
        assert!(t
            .call(&agent("mallory"), "detach_control_v1", &ticket)
            .is_err());
        t.call(&agent("alice"), "session_submit_v1", &submit)
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap()["id"],
            generation
        );
        let mut close = ticket;
        let actor = if generation == 0 {
            "alice"
        } else {
            close["registration_id"] = json!(t.proof);
            "bob"
        };
        t.call(&agent(actor), "detach_control_v1", &close).unwrap();
        assert!(t
            .call(&agent("alice"), "session_submit_v1", &submit)
            .is_err());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), stream.read_line(&mut line))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        drop(stream);
        old = Some(submit);
        assert!(t.publish(generation + 2, "original").is_null());
    }
}
