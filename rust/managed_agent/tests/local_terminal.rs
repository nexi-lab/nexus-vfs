#![cfg(feature = "subprocess-host")]

//! Real managed-service dispatch and a local host in the existing process. Terminal ownership itself
//! is exercised by subprocess's native PTY/ConPTY suite, not inferred here.

#[path = "common/session_control.rs"]
mod session_control;

use std::sync::Arc;
use std::time::{Duration, Instant};

use a2a::session::{SessionCodec, SessionEndpoint, SessionSide};
use kernel::kernel::OperationContext;
use serde_json::{json, Value};
use subprocess::local_host::LocalHost;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use session_control::{call, receive, send, session_kernel};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_terminal_uses_managed_authorization_control_and_instance_retirement() {
    let host = LocalHost::bind().await.unwrap();
    let offer = serde_json::to_value(host.offer()).unwrap();
    let kernel = session_kernel("terminal-worker");
    let control_kernel = Arc::clone(&kernel);
    let controller = tokio::task::spawn_blocking(move || {
        let request = json!({"agent_id":"terminal-worker", "local_host":offer});
        // A public user ID alone must not consume a host capability or
        // bypass the existing verified-controller admission requirement.
        let stranger = OperationContext::new("stranger", "root", false, None, false);
        assert!(control_kernel
            .dispatch_rust_call(
                "managed_agent",
                "start_session_v1",
                request.to_string().as_bytes(),
                &stranger
            )
            .unwrap()
            .is_err());
        let started = call(&control_kernel, "start_session_v1", request).unwrap();
        assert!(
            started["os_pid"].is_null(),
            "a terminal-owned host must not claim a daemon-attested OS PID"
        );
        let pid = started["session_id"].as_str().unwrap();
        let endpoint: SessionEndpoint =
            serde_json::from_value(started["session_endpoint"].clone()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let snapshot =
                call(&control_kernel, "get_session_v1", json!({"session_id":pid})).unwrap();
            if snapshot["state"] == "ready" {
                assert_eq!(snapshot["durable_session_id"], "terminal-durable-fixture");
                assert_eq!(snapshot["owner_id"], "operator");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "native runtime never became ready: {snapshot}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let attention_path = "/agents/terminal-worker/state";
        assert!(control_kernel
            .try_stat(attention_path, "root")
            .unwrap()
            .is_none());
        let mut codec = SessionCodec::new(endpoint.clone(), SessionSide::Controller).unwrap();
        let mut offset = 0;
        send(
            &control_kernel,
            &endpoint,
            &mut codec,
            json!({"jsonrpc":"2.0","id":1,"method":"fixture/echo","params":{"text":"control only"}}),
        );
        let answer = receive(&control_kernel, &endpoint, &mut codec, &mut offset);
        assert_eq!(
            answer,
            json!({"jsonrpc":"2.0","id":1,"result":{"text":"control only"}})
        );
        // Native and cohost transitions use the same registry writer; private
        // lifecycle notifications must not leak into the controller's ACP lane.
        for (id, state, reason) in [
            (2, "busy", None),
            (3, "awaiting_input", Some("permission")),
            (4, "awaiting_input", Some("question")),
            (5, "ready", None),
            (6, "busy", None),
            (7, "awaiting_input", Some("question")),
        ] {
            send(
                &control_kernel,
                &endpoint,
                &mut codec,
                json!({"jsonrpc":"2.0","id":id,"method":"fixture/state","params":{"state":state,"reason":reason}}),
            );
            let reply = receive(&control_kernel, &endpoint, &mut codec, &mut offset);
            assert_eq!(reply["id"], id);
            let snapshot =
                call(&control_kernel, "get_session_v1", json!({"session_id":pid})).unwrap();
            assert_eq!(snapshot["state"], state);
            assert_eq!(snapshot["reason"], json!(reason));
            assert_eq!(snapshot["durable_session_id"], "terminal-durable-fixture");
        }
        send(
            &control_kernel,
            &endpoint,
            &mut codec,
            json!({"jsonrpc":"2.0","id":8,"method":"fixture/session","params":{"session_id":"terminal-replaced-fixture"}}),
        );
        let reply = receive(&control_kernel, &endpoint, &mut codec, &mut offset);
        assert_eq!(reply["id"], 8);
        let snapshot = call(&control_kernel, "get_session_v1", json!({"session_id":pid})).unwrap();
        assert_eq!(snapshot["durable_session_id"], "terminal-replaced-fixture");
        assert_eq!(snapshot["session_endpoint"], started["session_endpoint"]);
        let stopped = call(
            &control_kernel,
            "cancel_v2",
            json!({"session_id":pid,"channel_id":endpoint.channel_id}),
        )
        .unwrap();
        assert_eq!(stopped["cancelled"], true);
        assert!(control_kernel
            .try_stat(attention_path, "root")
            .unwrap()
            .is_none());
        assert!(control_kernel
            .try_stat(&endpoint.transcript, "root")
            .unwrap()
            .is_some());
        assert!(call(&control_kernel, "get_session_v1", json!({"session_id":pid})).is_err());
    });
    let (stream, grant) = host.accept().await.unwrap();
    serve_native(stream, grant).await;
    controller.await.unwrap();
}

async fn serve_native(stream: tokio::net::TcpStream, grant: Value) {
    let mut stream = stream;
    assert_eq!(grant["instance"]["name"], "terminal-worker");
    assert_eq!(grant["instance"]["owner_id"], "operator");
    assert_eq!(grant["instance"]["zone_id"], "root");
    let readiness = json!({"jsonrpc":"2.0", "method":contracts::local_host::HOST_READY_METHOD,
            "params":{"session_id":"terminal-durable-fixture"}});
    stream
        .write_all(format!("{readiness}\n").as_bytes())
        .await
        .unwrap();
    // This output must stay on inherited stdout, never enter the ACP wire.
    println!("NATIVE_TERMINAL_STDOUT");
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await.unwrap() {
        let request: Value = serde_json::from_str(&line).unwrap();
        if request["method"] == "fixture/state" {
            let state = json!({"jsonrpc":"2.0","method":contracts::local_host::HOST_STATE_METHOD,
                    "params":{"state":request["params"]["state"],"reason":request["params"]["reason"]}});
            writer
                .write_all(format!("{state}\n").as_bytes())
                .await
                .unwrap();
        } else if request["method"] == "fixture/session" {
            let identity = json!({"jsonrpc":"2.0","method":contracts::local_host::HOST_SESSION_METHOD,
                    "params":request["params"]});
            writer
                .write_all(format!("{identity}\n").as_bytes())
                .await
                .unwrap();
        } else {
            assert_eq!(request["method"], "fixture/echo");
        }
        let reply = json!({"jsonrpc":"2.0", "id":request["id"], "result":request["params"]});
        writer
            .write_all(format!("{reply}\n").as_bytes())
            .await
            .unwrap();
    }
}
