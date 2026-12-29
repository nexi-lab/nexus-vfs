//! Real daemon, mTLS, credential replacement and durable reopening for a confined owner.

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use common::{free_port, Daemon, Vfs, LOG_FILTER};
use kernel::kernel::vfs_proto::{
    nexus_vfs_service_client::NexusVfsServiceClient, CallRequest, ReadRequest,
};
use lib::transport_primitives::{user_runtime_server_name, AgentCredential, LoadedCredential};
use nexus_raft::transport::{
    add_revoked_serial, call_get_crl, generate_session_agent_cert, generate_user_runtime_cert,
    generate_zone_ca, serial_from_cert_pem, serve_node_enrollment,
};
use transport::vault_use::proto::{
    JsonFields, ListOperationsRequest, ListOperationsResponse, Operation as GrantedOperation,
    UseRequest, UseResponse,
};

const BUDGET: Duration = Duration::from_secs(90);

#[tokio::test]
async fn signed_search_keeps_the_owner_boundary_and_reopens_committed_indexes() {
    use nexus_search_plugin::search_proto::{
        search_service_client::SearchServiceClient, DeletePathContextRequest, IndexRequest,
        ListPathContextsRequest, PutPathContextRequest, QueryRequest, QueryType, StatsRequest,
    };

    async fn assert_owned_hits(
        search: &mut SearchServiceClient<tonic::transport::Channel>,
        template: QueryRequest,
        real_models: bool,
    ) {
        let kinds: &[QueryType] = if real_models {
            &[QueryType::Keyword, QueryType::Semantic, QueryType::Hybrid]
        } else {
            &[QueryType::Keyword]
        };
        for &kind in kinds {
            let hits = search
                .query(QueryRequest {
                    query_type: kind as i32,
                    ..template.clone()
                })
                .await
                .unwrap()
                .into_inner();
            assert!(hits.error.is_none(), "{kind:?}: {hits:?}");
            assert!(
                hits.results.iter().any(|hit| hit.path == "/owner-note.md"),
                "{kind:?}: {hits:?}"
            );
        }
    }

    let root = tempfile::tempdir().unwrap();
    let plugins = common::search_plugin::signed_plugin(root.path());
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("server");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let mut clients = Vec::new();
    for owner in ["alice", "bob"] {
        let actor = format!("session-{owner}");
        let (cert, key) = generate_session_agent_cert(&actor, owner, 300, &ca, &ca_key).unwrap();
        clients.push(bundle(
            &root.path().join(owner),
            &actor,
            "alice",
            &ca,
            &cert,
            &key,
        ));
    }
    let models = root.path().join("empty-models");
    std::fs::create_dir(&models).unwrap();
    let real_models = std::env::var("NEXUS_SEARCH_E2E_MODEL_DIR").ok();
    let model_dir = real_models
        .as_deref()
        .unwrap_or_else(|| models.to_str().unwrap());
    let binary = std::env::var("NEXUS_SEARCH_USER_RUNTIME_BINARY")
        .unwrap_or_else(|_| common::bin().to_owned());
    eprintln!(
        "Search runtime binary under test: {binary}; real model: {}",
        real_models.is_some()
    );
    let data = root.path().join("owned-data");
    let unrelated = root.path().join("unrelated-data");
    let port = free_port();
    let spawn = || {
        Daemon::spawn_binary(
            &binary,
            &[
                "--data-dir",
                data.to_str().unwrap(),
                "--plugin-dir",
                plugins.to_str().unwrap(),
                "--bind-addr",
                &format!("127.0.0.1:{port}"),
                "serve-user",
                "--owner",
                "alice",
                "--credential",
                credential.to_str().unwrap(),
                "--crl-endpoint",
                issuer.address(),
            ],
            &[
                ("RUST_LOG", LOG_FILTER),
                (
                    "NEXUS_LOCAL_TRUSTED_KEYS_DIR",
                    root.path().join("trust").to_str().unwrap(),
                ),
                ("NEXUS_DATA_DIR", unrelated.to_str().unwrap()),
                ("NEXUS_SEARCH_MODEL_DIR", model_dir),
                ("NEXUS_SEARCH_EMBED_API_URL", ""),
                ("NEXUS_SEARCH_QUERY_EXPANSION", "false"),
                ("NEXUS_SEARCH_CONTEXTUAL_CHUNKING", "false"),
            ],
        )
    };
    let mut daemon = spawn();
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut owner = Vfs::connect_as_agent(port, &clients[0], BUDGET).await;
    owner
        .write_file("/owner-note.md", b"gentian durable owner document", "")
        .await
        .unwrap();
    let query = || QueryRequest {
        q: "gentian".into(),
        limit: 10,
        query_type: QueryType::Keyword as i32,
        ..Default::default()
    };
    let mut foreign = SearchServiceClient::new(dial_channel(port, &clients[1]).await.unwrap());
    let refusal = foreign.query(query()).await.unwrap_err();
    assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
    assert_eq!(
        refusal.message(),
        "request does not belong to this user runtime"
    );
    assert_eq!(
        foreign
            .index(IndexRequest::default())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        foreign
            .stats(StatsRequest::default())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    let mut search = SearchServiceClient::new(dial_channel(port, &clients[0]).await.unwrap());
    let indexed = search
        .index(IndexRequest {
            root_path: "/".into(),
            recursive: true,
            max_docs: 10,
            ..Default::default()
        })
        .await
        .expect("the confined owner must be able to index its own workspace")
        .into_inner();
    assert_eq!(indexed.indexed_count, 1, "{indexed:?}");
    assert_owned_hits(&mut search, query(), real_models.is_some()).await;
    let before = search
        .stats(StatsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(before.last_index_seq > 0, "{before:?}");
    assert_eq!(
        search
            .put_path_context(PutPathContextRequest::default())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        search
            .delete_path_context(DeletePathContextRequest::default())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    assert_eq!(
        search
            .list_path_contexts(ListPathContextsRequest::default())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );
    let mut invalid = tonic::Request::new(query());
    invalid
        .metadata_mut()
        .insert("authorization", "Bearer invalid".parse().unwrap());
    assert_eq!(
        search.query(invalid).await.unwrap_err().code(),
        tonic::Code::Unauthenticated
    );
    assert!(!unrelated.exists());
    assert!(!data.join("tls/ca-key.pem").exists());
    assert!(!data.join("tls/api-key-secret").exists());
    drop(search);
    drop(foreign);
    drop(owner);
    drop(daemon);
    let mut restarted = spawn();
    restarted
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut search = SearchServiceClient::new(dial_channel(port, &clients[0]).await.unwrap());
    assert_owned_hits(&mut search, query(), real_models.is_some()).await;
    let after = search
        .stats(StatsRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(after.last_index_seq >= before.last_index_seq, "{after:?}");
    assert_eq!(after.pending, 0);
    assert_eq!(after.indexing_in_progress, 0);
}

async fn dial_client(
    port: u16,
    credential: &LoadedCredential,
) -> Result<NexusVfsServiceClient<tonic::transport::Channel>, tonic::transport::Error> {
    Ok(NexusVfsServiceClient::new(
        dial_channel(port, credential).await?,
    ))
}

async fn dial_channel(
    port: u16,
    credential: &LoadedCredential,
) -> Result<tonic::transport::Channel, tonic::transport::Error> {
    use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&credential.ca_pem))
        .identity(Identity::from_pem(
            &credential.cert_pem,
            &credential.key_pem,
        ))
        .domain_name(&credential.server_name);
    let channel = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(3))
        .connect()
        .await?;
    Ok(channel)
}

#[derive(Clone, PartialEq, prost::Message)]
struct EmptyMessage {}

/// `PutSecretRequest` and `GetSecretResponse` of the Vault's `secrets.proto`
/// carry these three fields. Without a value it is a `GetSecretRequest`.
#[derive(Clone, PartialEq, prost::Message)]
struct VaultSecret {
    #[prost(string, tag = "1")]
    namespace: String,
    #[prost(string, tag = "2")]
    key: String,
    #[prost(string, tag = "3")]
    value: String,
}

/// One unary call on a gRPC service of the runtime.
async fn unary<Request, Response>(
    port: u16,
    credential: &LoadedCredential,
    path: &str,
    request: Request,
) -> Result<Response, tonic::Status>
where
    Request: prost::Message + 'static,
    Response: prost::Message + Default + 'static,
{
    let channel = dial_channel(port, credential).await.unwrap();
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready().await.unwrap();
    grpc.unary(
        tonic::Request::new(request),
        path.parse().unwrap(),
        tonic_prost::ProstCodec::default(),
    )
    .await
    .map(tonic::Response::into_inner)
}

/// The Vault's own secrets service.
const SECRETS: &str = "/nexus.secrets.v1.GenericSecretsService";
/// The runtime's service through which agents use the Vault.
const VAULT_USE: &str = "/nexus.vault.v1.VaultUseService";

async fn list_vault_metadata(
    port: u16,
    credential: &LoadedCredential,
) -> Result<EmptyMessage, tonic::Status> {
    unary(
        port,
        credential,
        &format!("{SECRETS}/ListSecrets"),
        EmptyMessage {},
    )
    .await
}

async fn granted_operations(
    port: u16,
    credential: &LoadedCredential,
) -> Result<Vec<GrantedOperation>, tonic::Status> {
    unary::<_, ListOperationsResponse>(
        port,
        credential,
        &format!("{VAULT_USE}/ListOperations"),
        ListOperationsRequest {},
    )
    .await
    .map(|listed| listed.operations)
}

async fn use_operation(
    port: u16,
    credential: &LoadedCredential,
    operation: &str,
    body: &[(&str, &str)],
) -> Result<UseResponse, tonic::Status> {
    let request = UseRequest {
        operation: operation.to_owned(),
        body: body
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    };
    unary(port, credential, &format!("{VAULT_USE}/Use"), request).await
}

fn assert_status<T: std::fmt::Debug>(
    result: Result<T, tonic::Status>,
    code: tonic::Code,
    message: &str,
) {
    let status = result.expect_err(message);
    assert_eq!((status.code(), status.message()), (code, message));
}

/// Call the Vault through the generic `Call` RPC, which dispatches it by its
/// plugin name.
async fn vault_call(
    port: u16,
    credential: &LoadedCredential,
    method: &str,
    request: &impl prost::Message,
) -> Result<Vec<u8>, tonic::Status> {
    let result = dial_client(port, credential)
        .await
        .unwrap()
        .call(CallRequest {
            method: format!("password-vault.{method}"),
            payload: request.encode_to_vec(),
            auth_token: String::new(),
        })
        .await?
        .into_inner();
    assert!(!result.is_error, "{method}: {result:?}");
    Ok(result.payload)
}

const RESERVED: &str = "this service is reserved for the runtime's own credential";

fn assert_reserved<T: std::fmt::Debug>(result: Result<T, tonic::Status>, what: &str) {
    let refusal = result.expect_err(what);
    assert_eq!(refusal.code(), tonic::Code::PermissionDenied, "{what}");
    assert_eq!(refusal.message(), RESERVED, "{what}");
}

fn assert_owner_refusal(is_error: bool, payload: &[u8]) {
    assert!(is_error, "cross-owner operation was accepted");
    let error: serde_json::Value = serde_json::from_slice(payload).unwrap();
    assert_eq!(error["code"], -32003, "{error}");
    assert_eq!(
        error["message"],
        "request does not belong to this user runtime"
    );
}

fn bundle(
    dir: &Path,
    actor: &str,
    owner: &str,
    ca: &[u8],
    cert: &[u8],
    key: &[u8],
) -> LoadedCredential {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("ca.pem"), ca).unwrap();
    std::fs::write(dir.join("agent.pem"), cert).unwrap();
    std::fs::write(dir.join("agent-key.pem"), key).unwrap();
    let mut manifest = AgentCredential::for_bundle(actor);
    manifest.server_name = user_runtime_server_name(owner).unwrap();
    manifest.write_to(dir).unwrap();
    AgentCredential::load(dir).unwrap()
}

fn start(data: &Path, credential: &Path, owner: &str, port: u16, crl: &str) -> Daemon {
    start_with_backends(data, credential, owner, port, None, ["--crl-endpoint", crl])
}

fn start_with_backends(
    data: &Path,
    credential: &Path,
    owner: &str,
    port: u16,
    config: Option<&Path>,
    crl: [&str; 2],
) -> Daemon {
    let bind = format!("127.0.0.1:{port}");
    let mut arguments = vec![
        "--data-dir",
        data.to_str().unwrap(),
        "--bind-addr",
        &bind,
        "serve-user",
        "--owner",
        owner,
        "--credential",
        credential.to_str().unwrap(),
    ];
    arguments.extend(crl);
    if let Some(config) = config {
        arguments.extend(["--backend-config", config.to_str().unwrap()]);
    }
    Daemon::spawn(&arguments, &[("RUST_LOG", LOG_FILTER)])
}

/// One test CA's revocation service: the `GetCrl` enrollment endpoint a
/// founder serves, over a revoked-serials file the test appends to.
struct Issuer {
    address: String,
    revoked: std::path::PathBuf,
    _stop: tokio::sync::oneshot::Sender<()>,
    _directory: tempfile::TempDir,
}

impl Issuer {
    async fn start(ca: &[u8], ca_key: &[u8]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let revoked = directory.path().join("revoked-serials");
        let address: std::net::SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(serve_node_enrollment(
            address,
            ca.to_vec(),
            ca_key.to_vec(),
            directory.path().join("join-token-hashes"),
            None,
            Some(revoked.clone()),
            async {
                let _ = stopped.await;
            },
        ));
        let address = address.to_string();
        let deadline = std::time::Instant::now() + BUDGET;
        while call_get_crl(&address, 2).await.is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "issuer did not serve a revocation list"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Self {
            address,
            revoked,
            _stop: stop,
            _directory: directory,
        }
    }

    fn address(&self) -> &str {
        &self.address
    }

    fn revoke(&self, certificate: &[u8]) {
        add_revoked_serial(&self.revoked, &serial_from_cert_pem(certificate).unwrap()).unwrap();
    }
}

/// A revocation list signed by `ca`, numbered `number`, issued `age` ago.
fn signed_crl(ca: &[u8], ca_key: &[u8], number: u64, revoked: &[&[u8]], age: Duration) -> Vec<u8> {
    let issuer = rcgen::Issuer::from_ca_cert_pem(
        std::str::from_utf8(ca).unwrap(),
        rcgen::KeyPair::from_pem(std::str::from_utf8(ca_key).unwrap()).unwrap(),
    )
    .unwrap();
    let issued = time::OffsetDateTime::now_utc() - age;
    rcgen::CertificateRevocationListParams {
        this_update: issued,
        next_update: issued + time::Duration::days(30),
        crl_number: rcgen::SerialNumber::from_slice(&number.to_be_bytes()),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from_slice(serial),
                revocation_time: issued,
                reason_code: Some(rcgen::RevocationReason::Unspecified),
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .unwrap()
    .pem()
    .unwrap()
    .into_bytes()
}

/// A session agent whose serial's DER encoding carries a leading zero octet, so
/// the list and the presented certificate must keep the same serial encoding.
fn padded_serial_agent(ca: &[u8], ca_key: &[u8], name: &str) -> (Vec<u8>, Vec<u8>) {
    loop {
        let (cert, key) = generate_session_agent_cert(name, "alice", 300, ca, ca_key).unwrap();
        if serial_from_cert_pem(&cert).unwrap().first() == Some(&0) {
            return (cert, key);
        }
    }
}

const NOT_CURRENT: &str = "certificate revocation status is not current";
/// One refresh interval plus slack for the list to be fetched and installed.
const REFRESH_BUDGET: Duration = Duration::from_secs(30);

/// Read until the connection is refused; panics if it is still served at the deadline.
async fn refused_within(vfs: &mut Vfs, path: &str, budget: Duration) -> String {
    let deadline = std::time::Instant::now() + budget;
    loop {
        if let Err(error) = vfs.read_file(path, "").await {
            return error;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{path} is still served"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn a_revoked_session_agent_is_refused_within_one_refresh_while_others_continue() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("credential");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let (revoked_cert, revoked_key) = padded_serial_agent(&ca, &ca_key, "session-revoked");
    let revoked = bundle(
        &root.path().join("revoked"),
        "session-revoked",
        "alice",
        &ca,
        &revoked_cert,
        &revoked_key,
    );
    let (kept_cert, kept_key) =
        generate_session_agent_cert("session-kept", "alice", 300, &ca, &ca_key).unwrap();
    let kept = bundle(
        &root.path().join("kept"),
        "session-kept",
        "alice",
        &ca,
        &kept_cert,
        &kept_key,
    );
    let port = free_port();
    let mut daemon = start(
        &root.path().join("data"),
        &credential,
        "alice",
        port,
        issuer.address(),
    );
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut revoked_vfs = Vfs::connect_as_agent(port, &revoked, BUDGET).await;
    revoked_vfs
        .write_file("/revoked.txt", b"before", "")
        .await
        .unwrap();
    let mut kept_vfs = Vfs::connect_as_agent(port, &kept, BUDGET).await;
    kept_vfs.write_file("/kept.txt", b"kept", "").await.unwrap();

    issuer.revoke(&revoked_cert);
    let error = refused_within(&mut revoked_vfs, "/revoked.txt", REFRESH_BUDGET).await;
    assert!(error.contains("invalid credentials"), "{error}");
    assert_eq!(kept_vfs.read_file("/kept.txt", "").await.unwrap(), b"kept");
    let mut reconnected = Vfs::dial_as_agent(port, &revoked).await;
    let error = reconnected.read_file("/revoked.txt", "").await.unwrap_err();
    assert!(error.contains("invalid credentials"), "{error}");
}

#[tokio::test]
async fn a_revocation_list_file_is_read_again_and_an_older_number_cannot_undo_it() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("credential");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let (agent_cert, agent_key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let agent = bundle(
        &root.path().join("agent"),
        "session-alice",
        "alice",
        &ca,
        &agent_cert,
        &agent_key,
    );
    let serial = serial_from_cert_pem(&agent_cert).unwrap();
    let list = root.path().join("revocation.pem");
    std::fs::write(&list, signed_crl(&ca, &ca_key, 2, &[], Duration::ZERO)).unwrap();
    let port = free_port();
    let mut daemon = start_with_backends(
        &root.path().join("data"),
        &credential,
        "alice",
        port,
        None,
        ["--crl-file", list.to_str().unwrap()],
    );
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut vfs = Vfs::connect_as_agent(port, &agent, BUDGET).await;
    vfs.write_file("/memory.txt", b"bytes", "").await.unwrap();

    std::fs::write(
        &list,
        signed_crl(&ca, &ca_key, 3, &[&serial], Duration::ZERO),
    )
    .unwrap();
    let error = refused_within(&mut vfs, "/memory.txt", REFRESH_BUDGET).await;
    assert!(error.contains("invalid credentials"), "{error}");

    std::fs::write(&list, signed_crl(&ca, &ca_key, 1, &[], Duration::ZERO)).unwrap();
    // Long enough for the runtime to read the older list at least twice.
    let deadline = std::time::Instant::now() + REFRESH_BUDGET;
    while std::time::Instant::now() < deadline {
        let error = vfs.read_file("/memory.txt", "").await.unwrap_err();
        assert!(
            error.contains("invalid credentials"),
            "an older list undid a revocation: {error}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    daemon
        .wait_for_log("revocation list refused", BUDGET)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_runtime_without_a_current_revocation_list_refuses_every_request() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("credential");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let (agent_cert, agent_key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let agent = bundle(
        &root.path().join("agent"),
        "session-alice",
        "alice",
        &ca,
        &agent_cert,
        &agent_key,
    );

    // No issuer answers: the runtime serves, but admits nobody.
    let unreachable = format!("127.0.0.1:{}", free_port());
    let port = free_port();
    let mut daemon = start(
        &root.path().join("unreachable"),
        &credential,
        "alice",
        port,
        &unreachable,
    );
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut vfs = Vfs::dial_as_agent(port, &agent).await;
    let error = vfs.read_file("/memory.txt", "").await.unwrap_err();
    assert!(error.contains(NOT_CURRENT), "{error}");
    drop(vfs);
    drop(daemon);

    // A list that ages past the freshness budget stops admitting, including
    // on a connection that was already open.
    let list = root.path().join("ageing.pem");
    std::fs::write(
        &list,
        signed_crl(&ca, &ca_key, 1, &[], Duration::from_secs(280)),
    )
    .unwrap();
    let port = free_port();
    let mut daemon = start_with_backends(
        &root.path().join("ageing"),
        &credential,
        "alice",
        port,
        None,
        ["--crl-file", list.to_str().unwrap()],
    );
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut vfs = Vfs::connect_as_agent(port, &agent, BUDGET).await;
    vfs.write_file("/memory.txt", b"bytes", "").await.unwrap();
    let error = refused_within(&mut vfs, "/memory.txt", Duration::from_secs(60)).await;
    assert!(error.contains(NOT_CURRENT), "{error}");
}

#[tokio::test]
async fn serve_user_without_a_revocation_source_does_not_start() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("credential");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let data = root.path().join("data");
    let mut rejected = Daemon::spawn(
        &[
            "--data-dir",
            data.to_str().unwrap(),
            "serve-user",
            "--owner",
            "alice",
            "--credential",
            credential.to_str().unwrap(),
        ],
        &[("RUST_LOG", LOG_FILTER)],
    );
    let log = rejected.wait_exit(BUDGET).await.unwrap();
    assert!(log.contains("--crl-endpoint"), "{log}");
    assert!(
        !data.exists(),
        "a runtime without a revocation source must not create storage"
    );
}

#[cfg(all(feature = "driver-cas-local", target_os = "linux"))]
#[tokio::test]
async fn durable_cas_mount_reopens_immutable_content_with_the_owner_boundary() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (server_cert, server_key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("server");
    bundle(
        &credential,
        "runtime-alice",
        "alice",
        &ca,
        &server_cert,
        &server_key,
    );
    let mut clients = Vec::new();
    for owner in ["alice", "bob"] {
        let actor = format!("session-{owner}");
        let (cert, key) = generate_session_agent_cert(&actor, owner, 300, &ca, &ca_key).unwrap();
        clients.push(bundle(
            &root.path().join(owner),
            &actor,
            "alice",
            &ca,
            &cert,
            &key,
        ));
    }
    let data = root.path().join("data");
    let backing = root.path().join("immutable-content");
    let config = root.path().join("backends.json");
    std::fs::write(&config, serde_json::to_vec(&serde_json::json!({"mounts": [{
        "path": "/managed-files", "backend_type": "cas-local-durable", "backend_name": "managed-files",
        "backend_params": {"local_root": backing}
    }]})).unwrap()).unwrap();
    let first = b"first durable runtime image";
    let next = b"replacement durable runtime image";
    let port = free_port();
    for turn in 0..3 {
        let mut daemon = start_with_backends(
            &data,
            &credential,
            "alice",
            port,
            Some(&config),
            ["--crl-endpoint", issuer.address()],
        );
        daemon
            .wait_for_log("confined user runtime ready", BUDGET)
            .await
            .unwrap();
        let mut owner = Vfs::connect_as_agent(port, &clients[0], BUDGET).await;
        match turn {
            0 => {
                owner
                    .write_file("/plain-note", b"ordinary root image", "")
                    .await
                    .unwrap();
                owner
                    .write_file("/managed-files/register", first, "")
                    .await
                    .unwrap();
            }
            1 => {
                assert_eq!(
                    owner
                        .read_file("/managed-files/register", "")
                        .await
                        .unwrap(),
                    first
                );
                owner
                    .write_file("/managed-files/register", next, "")
                    .await
                    .unwrap();
            }
            _ => assert_eq!(
                owner
                    .read_file("/managed-files/register", "")
                    .await
                    .unwrap(),
                next
            ),
        }
        assert_eq!(
            owner.read_file("/plain-note", "").await.unwrap(),
            b"ordinary root image"
        );
        for bytes in [first.as_slice(), next.as_slice()]
            .into_iter()
            .take(if turn == 0 { 1 } else { 2 })
        {
            let hash = lib::hash::hash_content(bytes);
            assert!(backing
                .join(format!("cas/{}/{}/{hash}", &hash[..2], &hash[2..4]))
                .is_file());
        }
        assert!(!data.join("rootfs/managed-files/register").exists());
        let mut outsider = dial_client(port, &clients[1]).await.unwrap();
        let refusal = outsider
            .read(ReadRequest {
                path: "/managed-files/register".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_owner_refusal(refusal.is_error, &refusal.error_payload);
        let unmounted = root.path().join("unmounted");
        assert!(owner
            .mount_backend(
                "/unauthorized",
                "cas-local-durable",
                &[("local_root", unmounted.to_str().unwrap())],
                ""
            )
            .await
            .is_err());
        assert!(!unmounted.exists());
        drop(outsider);
        drop(owner);
        drop(daemon);
    }
    let hash = lib::hash::hash_content(next);
    let object = backing.join(format!("cas/{}/{}/{hash}", &hash[..2], &hash[2..4]));
    let corrupted = b"a different durable runtime image";
    std::fs::write(&object, corrupted).unwrap();
    let mut daemon = start_with_backends(
        &data,
        &credential,
        "alice",
        port,
        Some(&config),
        ["--crl-endpoint", issuer.address()],
    );
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut owner = Vfs::connect_as_agent(port, &clients[0], BUDGET).await;
    assert_eq!(
        owner.read_file("/plain-note", "").await.unwrap(),
        b"ordinary root image"
    );
    let directory = data.join("rootfs/untracked-directory");
    std::fs::create_dir(&directory).unwrap();
    let response = owner
        .rpc()
        .read(ReadRequest {
            path: "/untracked-directory".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        response.is_error && response.content.is_empty(),
        "{response:?}"
    );
    let error: serde_json::Value = serde_json::from_slice(&response.error_payload).unwrap();
    assert_eq!(
        error["code"],
        contracts::RpcErrorCode::InternalError as i64,
        "{error}"
    );
    std::fs::remove_dir(&directory).unwrap();
    std::fs::write(&directory, b"file at the same path").unwrap();
    assert_eq!(
        owner.read_file("/untracked-directory", "").await.unwrap(),
        b"file at the same path"
    );
    let error = owner
        .read_file("/managed-files/register", "")
        .await
        .unwrap_err();
    assert!(error.contains("content hash"), "{error}");
    assert_eq!(std::fs::read(&object).unwrap(), corrupted);
    owner
        .write_file("/managed-files/register", b"a complete replacement", "")
        .await
        .unwrap();
    assert_eq!(
        owner
            .read_file("/managed-files/register", "")
            .await
            .unwrap(),
        b"a complete replacement"
    );
    assert_eq!(std::fs::read(object).unwrap(), corrupted);
}

#[tokio::test]
async fn required_durable_backend_obeys_build_and_platform_at_startup() {
    use backends::provider::DefaultObjectStoreProvider;
    use kernel::hal::object_store_provider::ObjectStoreProvider;

    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("server");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let backing = root.path().join("unavailable-content");
    let config = root.path().join("backends.json");
    std::fs::write(&config, serde_json::to_vec(&serde_json::json!({"mounts": [{
        "path": "/managed-files", "backend_type": "cas-local-durable", "backend_name": "managed-files",
        "backend_params": {"local_root": backing}
    }]})).unwrap()).unwrap();
    let mut daemon = start_with_backends(
        &root.path().join("data"),
        &credential,
        "alice",
        free_port(),
        Some(&config),
        ["--crl-endpoint", issuer.address()],
    );
    let is_available = DefaultObjectStoreProvider.can_build("cas-local-durable");
    if is_available && cfg!(target_os = "linux") {
        daemon
            .wait_for_log("confined user runtime ready", BUDGET)
            .await
            .unwrap();
        assert!(backing.is_dir());
    } else {
        let output = daemon
            .wait_exit(BUDGET)
            .await
            .expect("unsupported required backend must refuse startup");
        let diagnostic = if is_available {
            "complete CAS durability is not qualified on this platform"
        } else {
            "is unavailable in this build"
        };
        assert!(output.contains(diagnostic), "{output}");
        assert!(!backing.exists());
        assert!(!output.contains("confined user runtime ready"));
    }
}

#[cfg(feature = "driver-ai")]
#[tokio::test]
async fn local_backend_configuration_serves_model_requests_without_granting_mount_authority() {
    model_backend_survives_restart(false).await;
}

#[cfg(feature = "driver-ai")]
#[tokio::test]
async fn replica_backend_configuration_serves_model_requests_without_granting_mount_authority() {
    model_backend_survives_restart(true).await;
}

#[cfg(feature = "driver-ai")]
async fn model_backend_survives_restart(is_replica: bool) {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider_url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    let key = "runtime-provider-key-must-not-be-durable";
    let provider = tokio::spawn(async move {
        for text in ["MODEL-FIRST", "MODEL-AFTER-RESTART"] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut chunk = [0; 4096];
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0, "provider request closed before its body");
                bytes.extend_from_slice(&chunk[..count]);
                if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&bytes[..end]).unwrap().to_lowercase();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.strip_prefix("content-length:")
                                .map(|value| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap();
                    if bytes.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            captured
                .lock()
                .unwrap()
                .push(String::from_utf8(bytes).unwrap());
            let body = format!(
                "data: {{\"model\":\"fixture\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n\
                 data: {{\"model\":\"fixture\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}]}}\n\n\
                 data: [DONE]\n\n"
            );
            socket.write_all(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
            ).as_bytes()).await.unwrap();
        }
    });
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (server_cert, server_key) = if is_replica {
        nexus_raft::transport::generate_user_replica_cert(
            "runtime-alice",
            "alice",
            31,
            300,
            &ca,
            &ca_key,
        )
        .unwrap()
    } else {
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap()
    };
    let credential = root.path().join("credential");
    bundle(
        &credential,
        "runtime-alice",
        "alice",
        &ca,
        &server_cert,
        &server_key,
    );
    let (cert, key_material) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let alice = bundle(
        &root.path().join("alice"),
        "session-alice",
        "alice",
        &ca,
        &cert,
        &key_material,
    );
    let data = root.path().join("data");
    let config = root.path().join("backends.json");
    std::fs::write(&config, serde_json::to_vec(&serde_json::json!({"mounts": [{
        "path": "/models/openai", "backend_type": "openai", "backend_name": "user-provider",
        "backend_params": {"base_url": provider_url, "blob_root": data.join("model-blobs"), "api_key": key}
    }]})).unwrap()).unwrap();
    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    let seed = format!("127.0.0.1:{}", free_port());
    let mut arguments = vec!["--data-dir", data.to_str().unwrap(), "--bind-addr", &bind];
    if is_replica {
        arguments.extend(["--advertise-addr", &bind, "--peers", &seed]);
    }
    arguments.extend([
        "serve-user",
        "--owner",
        "alice",
        "--credential",
        credential.to_str().unwrap(),
        "--crl-endpoint",
        issuer.address(),
        "--backend-config",
        config.to_str().unwrap(),
    ]);
    for (index, reply) in ["MODEL-FIRST", "MODEL-AFTER-RESTART"].iter().enumerate() {
        let mut daemon = Daemon::spawn(&arguments, &[("RUST_LOG", LOG_FILTER)]);
        daemon
            .wait_for_log("confined user runtime ready", BUDGET)
            .await
            .unwrap();
        let mut owner = Vfs::connect_as_agent(port, &alice, BUDGET).await;
        let request = serde_json::json!({"model": "fixture", "messages": [{"role": "user", "content": "boot-model-probe"}], "max_tokens": 32});
        let prompt = format!("/models/openai/turn-{index}.prompt");
        let response = format!("/models/openai/turn-{index}.reply");
        owner
            .write_file(&prompt, request.to_string().as_bytes(), "")
            .await
            .unwrap();
        let deadline = std::time::Instant::now() + BUDGET;
        loop {
            if let Ok(bytes) = owner.stream_collect_all(&response, "").await {
                let text = String::from_utf8(bytes).unwrap();
                assert!(!text.contains("\"error\""), "{text}");
                if text.contains("\"done\"") {
                    assert!(text.contains(reply), "{text}");
                    break;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "reply did not complete: {}",
                daemon.drain()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if index == 1 {
            assert!(String::from_utf8(
                owner
                    .read_file("/models/openai/turn-0.prompt", "")
                    .await
                    .unwrap()
            )
            .unwrap()
            .contains("boot-model-probe"));
        }
        assert!(
            owner
                .mount_backend(
                    "/another-model",
                    "openai",
                    &[("blob_root", root.path().to_str().unwrap())],
                    ""
                )
                .await
                .is_err(),
            "ordinary user must still lack mount authority"
        );
        drop(owner);
        drop(daemon);
    }
    provider.await.unwrap();
    let captured = requests.lock().unwrap();
    assert_eq!(captured.len(), 2);
    for request in &*captured {
        assert!(request
            .to_lowercase()
            .contains(&format!("authorization: bearer {key}")));
        assert!(request.contains("boot-model-probe"));
    }
    fn assert_no_key(dir: &Path, key: &[u8]) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                assert_no_key(&path, key);
            } else {
                assert!(
                    !std::fs::read(&path)
                        .unwrap()
                        .windows(key.len())
                        .any(|part| part == key),
                    "provider credential persisted in {}",
                    path.display()
                );
            }
        }
    }
    assert_no_key(&data, key.as_bytes());
    assert!(!data.join("tls/ca-key.pem").exists());
}

#[tokio::test]
async fn malformed_startup_backends_fail_before_touching_owner_storage() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("credential");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let mount =
        serde_json::json!({"path": "/model", "backend_type": "openai", "backend_name": "fixture"});
    let cases = [
        serde_json::json!({"mounts": [{"path": "/proc/model", "backend_type": "openai", "backend_name": "fixture"}]}),
        serde_json::json!({"mounts": [{"path": "/model/../agent", "backend_type": "openai", "backend_name": "fixture"}]}),
        serde_json::json!({"mounts": [mount.clone(), mount]}),
        serde_json::json!({"mounts": [{"path": "/external", "backend_type": "remote", "backend_name": "fixture"}]}),
        serde_json::json!({"mounts": [], "zone_id": "foreign-zone"}),
    ];
    for (index, config) in cases.into_iter().enumerate() {
        let data = root.path().join(format!("data-{index}"));
        let config_path = root.path().join(format!("config-{index}.json"));
        std::fs::write(&config_path, config.to_string()).unwrap();
        let mut daemon = Daemon::spawn(
            &[
                "--data-dir",
                data.to_str().unwrap(),
                "serve-user",
                "--owner",
                "alice",
                "--credential",
                credential.to_str().unwrap(),
                "--crl-endpoint",
                issuer.address(),
                "--backend-config",
                config_path.to_str().unwrap(),
            ],
            &[("RUST_LOG", LOG_FILTER)],
        );
        let log = daemon
            .wait_exit(BUDGET)
            .await
            .expect("malformed backends must refuse startup");
        assert!(!data.exists(), "case {index} touched storage: {log}");
        assert!(log.contains("runtime backend"), "{log}");
    }
}

#[tokio::test]
async fn a_requested_unsigned_plugin_blocks_the_confined_server() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("credential");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let plugins = root.path().join("plugins");
    std::fs::create_dir(&plugins).unwrap();
    let name = format!("unsigned{}", std::env::consts::DLL_SUFFIX);
    std::fs::write(plugins.join(&name), b"unverified bytes").unwrap();
    let data = root.path().join("data");
    let bind = format!("127.0.0.1:{}", free_port());
    let mut rejected = Daemon::spawn(
        &[
            "--data-dir",
            data.to_str().unwrap(),
            "--bind-addr",
            &bind,
            "--plugin-dir",
            plugins.to_str().unwrap(),
            "serve-user",
            "--owner",
            "alice",
            "--credential",
            credential.to_str().unwrap(),
            "--crl-endpoint",
            issuer.address(),
        ],
        &[("RUST_LOG", LOG_FILTER)],
    );
    let log = rejected.wait_exit(BUDGET).await.unwrap();
    assert!(
        log.contains(&name) && log.to_lowercase().contains("signature"),
        "{log}"
    );
    assert!(!log.contains("confined user runtime ready"), "{log}");
}

#[tokio::test]
#[ignore = "requires NEXUS_VAULT_PLUGIN_DIR containing the signed release library"]
async fn signed_vault_uses_the_owned_data_root_and_keeps_the_owner_boundary() {
    let plugins = std::env::var("NEXUS_VAULT_PLUGIN_DIR").expect("signed Vault fixture directory");
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("server");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let data = root.path().join("owned-data");
    let unrelated = root.path().join("unrelated-data");
    let port = free_port();
    let mut daemon = Daemon::spawn(
        &[
            "--data-dir",
            data.to_str().unwrap(),
            "--plugin-dir",
            &plugins,
            "--bind-addr",
            &format!("127.0.0.1:{port}"),
            "serve-user",
            "--owner",
            "alice",
            "--credential",
            credential.to_str().unwrap(),
            "--crl-endpoint",
            issuer.address(),
        ],
        &[
            ("RUST_LOG", LOG_FILTER),
            ("NEXUS_DATA_DIR", unrelated.to_str().unwrap()),
        ],
    );
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    assert!(data.join("vault/master.key").is_file());
    assert!(
        !unrelated.exists(),
        "plugins must use the selected durable data root"
    );
    let runtime_client = AgentCredential::load(&credential).unwrap();
    list_vault_metadata(port, &runtime_client).await.unwrap();
    // An empty protobuf ListSecretsRequest asks the actual Vault for its metadata.
    let listed = vault_call(port, &runtime_client, "secret_list", &EmptyMessage {})
        .await
        .unwrap();
    assert!(listed.is_empty(), "a fresh Vault contains no secrets");
    for owner in ["alice", "bob"] {
        let (cert, key) =
            generate_session_agent_cert("session-reader", owner, 300, &ca, &ca_key).unwrap();
        let client_bundle = bundle(
            &root.path().join(owner),
            "session-reader",
            "alice",
            &ca,
            &cert,
            &key,
        );
        let called = vault_call(port, &client_bundle, "secret_list", &EmptyMessage {}).await;
        let native = list_vault_metadata(port, &client_bundle).await;
        if owner == "alice" {
            // The owner's agents reach secrets through granted operations only.
            assert_reserved(called, "an agent lists through the Call RPC");
            assert_reserved(native, "an agent lists through the Vault's own service");
        } else {
            for refusal in [called.unwrap_err(), native.unwrap_err()] {
                assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
                assert_eq!(
                    refusal.message(),
                    "request does not belong to this user runtime"
                );
            }
        }
    }
    drop(daemon);
}

/// A confined runtime of `alice` that has loaded the signed Vault.
struct VaultRuntime {
    root: tempfile::TempDir,
    ca: Vec<u8>,
    ca_key: Vec<u8>,
    _issuer: Issuer,
    daemon: Daemon,
    port: u16,
    /// The runtime's own credential.
    runtime: LoadedCredential,
}

impl VaultRuntime {
    /// Start the runtime, with `grants` as its Vault grants file when given.
    async fn start(grants: Option<&serde_json::Value>, env: &[(&str, &str)]) -> Self {
        let plugins =
            std::env::var("NEXUS_VAULT_PLUGIN_DIR").expect("signed Vault fixture directory");
        let root = tempfile::tempdir().unwrap();
        let (ca, ca_key) = generate_zone_ca("root").unwrap();
        let issuer = Issuer::start(&ca, &ca_key).await;
        let (cert, key) =
            generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
        let credential = root.path().join("server");
        let runtime = bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
        let port = free_port();
        let bind = format!("127.0.0.1:{port}");
        let data = root.path().join("data");
        let grants_file = root.path().join("grants.json");
        let mut arguments = vec![
            "--data-dir",
            data.to_str().unwrap(),
            "--plugin-dir",
            &plugins,
            "--bind-addr",
            &bind,
            "serve-user",
            "--owner",
            "alice",
            "--credential",
            credential.to_str().unwrap(),
            "--crl-endpoint",
            issuer.address(),
        ];
        if let Some(grants) = grants {
            std::fs::write(&grants_file, grants.to_string()).unwrap();
            arguments.extend(["--vault-grants", grants_file.to_str().unwrap()]);
        }
        let mut environment = vec![("RUST_LOG", LOG_FILTER)];
        environment.extend_from_slice(env);
        let mut daemon = Daemon::spawn(&arguments, &environment);
        daemon
            .wait_for_log("confined user runtime ready", BUDGET)
            .await
            .unwrap();
        Self {
            root,
            ca,
            ca_key,
            _issuer: issuer,
            daemon,
            port,
            runtime,
        }
    }

    fn grants_file(&self) -> std::path::PathBuf {
        self.root.path().join("grants.json")
    }

    /// A session agent `name` of `owner`, dialing this runtime.
    fn agent_of(&self, owner: &str, name: &str) -> LoadedCredential {
        let (cert, key) =
            generate_session_agent_cert(name, owner, 300, &self.ca, &self.ca_key).unwrap();
        bundle(
            &self.root.path().join(format!("{owner}-{name}")),
            name,
            "alice",
            &self.ca,
            &cert,
            &key,
        )
    }

    /// A session agent of the runtime's owner.
    fn agent(&self, name: &str) -> LoadedCredential {
        self.agent_of("alice", name)
    }

    /// Store the secret `live/<key>` with the runtime's credential.
    async fn store(&self, key: &str, value: &str) {
        let secret = VaultSecret {
            namespace: "live".into(),
            key: key.into(),
            value: value.into(),
        };
        vault_call(self.port, &self.runtime, "secret_put", &secret)
            .await
            .unwrap();
    }

    /// Store `live/canary` and return its value.
    async fn store_canary(&self) -> String {
        let value = format!("canary-{}-{}", self.port, std::process::id());
        self.store("canary", &value).await;
        value
    }
}

/// The runtime's own credential stores and reads secrets on both paths to the
/// Vault. An agent of the same owner reads, writes and lists nothing on either,
/// and with no grants file the runtime performs nothing for it.
#[tokio::test]
#[ignore = "requires NEXUS_VAULT_PLUGIN_DIR containing the signed release library"]
async fn signed_vault_secrets_reach_only_the_runtime_credential() {
    let runtime = VaultRuntime::start(None, &[]).await;
    let (port, owner) = (runtime.port, &runtime.runtime);
    let agent = runtime.agent("session-reader");
    let attempt = VaultSecret {
        namespace: "live".into(),
        key: "canary".into(),
        value: "written-by-an-agent".into(),
    };
    let wanted = VaultSecret {
        value: String::new(),
        ..attempt.clone()
    };

    // Before anything is stored, an agent cannot create the secret either.
    assert_reserved(
        vault_call(port, &agent, "secret_put", &attempt).await,
        "an agent writes through the Call RPC",
    );
    assert_reserved(
        unary::<_, EmptyMessage>(port, &agent, &format!("{SECRETS}/PutSecret"), attempt).await,
        "an agent writes through the Vault's own service",
    );

    let canary = runtime.store_canary().await;
    let read: VaultSecret = unary(port, owner, &format!("{SECRETS}/GetSecret"), wanted.clone())
        .await
        .unwrap();
    assert_eq!(read.value, canary, "written by Call, read natively");
    let read: VaultSecret = prost::Message::decode(
        vault_call(port, owner, "secret_get", &wanted)
            .await
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(read.value, canary, "read through the Call RPC");

    for method in [
        "secret_get",
        "secret_list",
        "secret_list_versions",
        "secret_delete",
    ] {
        assert_reserved(
            vault_call(port, &agent, method, &wanted).await,
            &format!("an agent calls {method} through the Call RPC"),
        );
    }
    for path in [
        format!("{SECRETS}/GetSecret"),
        format!("{SECRETS}/ListSecrets"),
        format!("{SECRETS}/ListSecretVersions"),
        format!("{SECRETS}/DeleteSecret"),
        // The password service of the same plugin is reserved with it.
        "/nexus.password_vault.v1.PasswordVaultService/ListEntries".to_owned(),
    ] {
        assert_reserved(
            unary::<_, EmptyMessage>(port, &agent, &path, wanted.clone()).await,
            &format!("an agent calls {path}"),
        );
    }

    // Another owner's runtime credential is not this runtime's own.
    let (cert, key) =
        generate_user_runtime_cert("runtime-bob", "bob", 300, &runtime.ca, &runtime.ca_key)
            .unwrap();
    let foreign = bundle(
        &runtime.root.path().join("runtime-bob"),
        "runtime-bob",
        "alice",
        &runtime.ca,
        &cert,
        &key,
    );
    const ELSEWHERE: &str = "user runtime credential belongs to another endpoint";
    assert_status(
        vault_call(port, &foreign, "secret_get", &wanted).await,
        tonic::Code::PermissionDenied,
        ELSEWHERE,
    );
    assert_status(
        unary::<_, VaultSecret>(
            port,
            &foreign,
            &format!("{SECRETS}/GetSecret"),
            wanted.clone(),
        )
        .await,
        tonic::Code::PermissionDenied,
        ELSEWHERE,
    );

    const NO_GRANTS: &str = "this runtime has no Vault grants";
    assert_status(
        granted_operations(port, &agent).await,
        tonic::Code::PermissionDenied,
        NO_GRANTS,
    );
    assert_status(
        use_operation(port, &agent, "charge", &[]).await,
        tonic::Code::PermissionDenied,
        NO_GRANTS,
    );

    // Nothing an agent was refused changed what the runtime reads back.
    let read: VaultSecret = unary(port, owner, &format!("{SECRETS}/GetSecret"), wanted)
        .await
        .unwrap();
    assert_eq!(read.value, canary);
    assert!(
        !runtime.daemon.log_contains(&canary),
        "the runtime log carried the secret"
    );
}

/// A stand-in for the service an operation calls. It keeps what it received.
#[derive(Clone, Default)]
struct Target {
    received: std::sync::Arc<std::sync::Mutex<Vec<Received>>>,
}

#[derive(Clone, Debug)]
struct Received {
    method: String,
    path: String,
    host: Option<String>,
    authorization: Option<String>,
    api_key: Option<String>,
    content_type: Option<String>,
    body: String,
}

impl Target {
    /// Serve on a loopback port; returns the target and its origin.
    async fn start() -> (Self, String) {
        let target = Self::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new()
            .fallback(target_answer)
            .with_state(target.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (target, origin)
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

async fn target_answer(
    axum::extract::State(target): axum::extract::State<Target>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: String,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    let header = |name: &str| {
        headers
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
    };
    let authorization = header("authorization");
    target.received.lock().unwrap().push(Received {
        method: method.to_string(),
        path: uri.path().to_owned(),
        host: header("host"),
        authorization: authorization.clone(),
        api_key: header("x-api-key"),
        content_type: header("content-type"),
        body,
    });
    match uri.path() {
        // Answers with parts no operation names, a header sent twice, and the
        // credential it was sent.
        "/v1/charge" => {
            let echo = authorization.clone().unwrap_or_default();
            let mut answer = (
                StatusCode::CREATED,
                axum::Json(serde_json::json!({
                    "id": "ch_1",
                    "unnamed": "internal",
                    "echo": {"authorization": authorization},
                })),
            )
                .into_response();
            for (name, value) in [
                ("x-request-id", "req-7"),
                ("x-unnamed", "internal"),
                ("x-multi", "one"),
                ("x-multi", "two"),
                ("x-echo", echo.as_str()),
            ] {
                answer.headers_mut().append(name, value.parse().unwrap());
            }
            answer
        }
        "/v1/large" => axum::Json(serde_json::json!({"id": "x".repeat(200)})).into_response(),
        "/v1/text" => "not json".into_response(),
        "/v1/moved" => (
            StatusCode::FOUND,
            [(
                "location",
                format!("http://{}/v1/elsewhere", header("host").unwrap()),
            )],
        )
            .into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A loopback listener that reads one request head per connection, writes
/// `reply`, and then closes the connection or, when it `stalls`, keeps it open
/// in silence. Returns its origin and everything it read.
async fn raw_target(
    reply: &'static [u8],
    stalls: bool,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = std::sync::Arc::clone(&heard);
    tokio::spawn(async move {
        let mut open = Vec::new();
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match socket.read(&mut chunk).await {
                    Ok(count) if count > 0 => request.extend_from_slice(&chunk[..count]),
                    _ => break,
                }
            }
            kept.lock().unwrap().extend_from_slice(&request);
            socket.write_all(reply).await.unwrap();
            if stalls {
                open.push(socket);
            }
        }
    });
    (origin, heard)
}

/// A certificate authority for https targets.
struct TargetCa {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl TargetCa {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let pem = params.self_signed(&key).unwrap().pem();
        Self {
            issuer: rcgen::Issuer::new(params, key),
            pem,
        }
    }

    /// A server certificate for `name`, an IP address or a DNS name.
    fn server(&self, name: &str) -> rustls::ServerConfig {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let certificate = params.signed_by(&key, &self.issuer).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap()
    }
}

/// An https target on a loopback port with the certificate of `config`. It
/// answers each request it can read with `{"id":"tls"}`. Returns its origin and
/// the head of each request it read.
async fn tls_target(
    config: rustls::ServerConfig,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = std::sync::Arc::clone(&heard);
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let Ok(mut stream) = acceptor.accept(socket).await else {
                continue;
            };
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut chunk).await {
                    Ok(count) if count > 0 => request.extend_from_slice(&chunk[..count]),
                    _ => break,
                }
            }
            kept.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&request).into_owned());
            let body = r#"{"id":"tls"}"#;
            let answer = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (origin, heard)
}

/// An http operation of a grants file. It carries `live/canary` as a bearer
/// token and names no part of the response.
fn operation(id: &str, method: &str, origin: &str, path: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "http",
        "id": id,
        "ref": "live/canary",
        "method": method,
        "origin": origin,
        "path": path,
        "header": "Authorization",
        "scheme": "Bearer",
        "redirect": "deny",
        "response": {"headers": [], "jsonFields": []},
    })
}

/// A grants file of `alice`; each grant is `(agent, operation, expiresAt)`.
fn grants_file(
    operations: &[serde_json::Value],
    grants: &[(&str, &str, &str)],
) -> serde_json::Value {
    let grants: Vec<_> = grants
        .iter()
        .map(|(agent, operation, expires_at)| {
            serde_json::json!({"agent": agent, "operation": operation, "expiresAt": expires_at})
        })
        .collect();
    serde_json::json!({"version": 1, "owner": "alice", "operations": operations, "grants": grants})
}

const LATER: &str = "2099-01-01T00:00:00Z";
const EARLIER: &str = "2020-01-01T00:00:00Z";

fn strings<const N: usize>(pairs: [(&str, &str); N]) -> HashMap<String, String> {
    pairs
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// An agent sees and uses exactly the operations the owner's file grants it
/// now: not another agent's, not an expired one, and none once the grant leaves
/// the file or the file stops being valid.
#[tokio::test]
#[ignore = "requires NEXUS_VAULT_PLUGIN_DIR containing the signed release library"]
async fn signed_vault_operations_follow_the_owners_grants_file() {
    use tonic::Code::{FailedPrecondition, InvalidArgument, PermissionDenied};
    let (target, origin) = Target::start().await;
    let mut charge = operation("charge", "POST", &origin, "/v1/charge");
    // The currency pattern alternates between its anchors: it admits the two
    // values only because a pattern must match the whole of a value.
    charge["body"] = serde_json::json!({"amount": "^[0-9]{1,6}$", "currency": "^usd|eur$"});
    charge["response"] = serde_json::json!({
        "headers": ["X-Request-Id", "X-Multi", "X-Absent"],
        "jsonFields": ["/id", "/absent"],
    });
    let operations = [
        charge,
        operation("refund", "POST", &origin, "/v1/refund"),
        operation("lapsed", "POST", &origin, "/v1/lapsed"),
    ];
    let all = [
        ("session-reader", "charge", LATER),
        ("session-reader", "lapsed", EARLIER),
        ("session-other", "refund", LATER),
    ];
    let runtime = VaultRuntime::start(Some(&grants_file(&operations, &all)), &[]).await;
    let port = runtime.port;
    let reader = runtime.agent("session-reader");
    let other = runtime.agent("session-other");
    let canary = runtime.store_canary().await;
    let ids = |listed: Vec<GrantedOperation>| -> Vec<String> {
        listed.into_iter().map(|operation| operation.id).collect()
    };

    let listed = granted_operations(port, &reader).await.unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    let charge = &listed[0];
    assert_eq!(
        [
            charge.id.as_str(),
            charge.secret_ref.as_str(),
            charge.method.as_str(),
            charge.origin.as_str(),
            charge.path.as_str(),
            charge.expires_at.as_str(),
        ],
        [
            "charge",
            "live/canary",
            "POST",
            origin.as_str(),
            "/v1/charge",
            LATER
        ]
    );
    assert_eq!(
        charge.body,
        strings([("amount", "^[0-9]{1,6}$"), ("currency", "^usd|eur$")])
    );
    assert_eq!(
        charge.response_headers,
        ["X-Request-Id", "X-Multi", "X-Absent"]
    );
    assert_eq!(charge.response_json_fields, ["/id", "/absent"]);
    assert_eq!(
        ids(granted_operations(port, &other).await.unwrap()),
        ["refund"]
    );
    assert!(granted_operations(port, &runtime.agent("session-new"))
        .await
        .unwrap()
        .is_empty());
    // Another owner's agent of the same name is not this owner's agent.
    assert_status(
        granted_operations(port, &runtime.agent_of("bob", "session-reader")).await,
        PermissionDenied,
        "request does not belong to this user runtime",
    );

    let amount = [("amount", "42"), ("currency", "usd")];
    let paid = use_operation(port, &reader, "charge", &amount)
        .await
        .unwrap();
    assert_eq!(paid.status, 201);
    assert_eq!(
        paid.headers,
        strings([("x-request-id", "req-7"), ("x-multi", "one, two")])
    );
    assert_eq!(paid.json_fields, strings([("/id", "\"ch_1\"")]));
    assert_eq!(paid.json(), JsonFields::Read);
    assert!(paid.withheld.is_empty(), "{paid:?}");
    let received = target.received();
    assert_eq!(received.len(), 1, "{received:?}");
    assert_eq!(
        (received[0].method.as_str(), received[0].path.as_str()),
        ("POST", "/v1/charge")
    );
    assert_eq!(received[0].authorization, Some(format!("Bearer {canary}")));
    assert_eq!(
        received[0].content_type.as_deref(),
        Some("application/json")
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&received[0].body).unwrap(),
        serde_json::json!({"amount": "42", "currency": "usd"})
    );

    let not_granted = |id: &str| format!("operation `{id}` is not granted to this agent");
    assert_status(
        use_operation(port, &other, "charge", &amount).await,
        PermissionDenied,
        &not_granted("charge"),
    );
    for id in ["refund", "lapsed", "undefined"] {
        assert_status(
            use_operation(port, &reader, id, &[]).await,
            PermissionDenied,
            &not_granted(id),
        );
    }
    for (body, message) in [
        (
            &[("amount", "42 "), ("currency", "usd")][..],
            "operation `charge` body `amount` does not match its declared pattern",
        ),
        (
            &[("amount", "42"), ("currency", "usdx")][..],
            "operation `charge` body `currency` does not match its declared pattern",
        ),
        (
            &[("amount", "42")][..],
            "operation `charge` requires body `currency`",
        ),
        (
            &[("amount", "42"), ("currency", "usd"), ("to", "x")][..],
            "operation `charge` declares no body `to`",
        ),
    ] {
        assert_status(
            use_operation(port, &reader, "charge", body).await,
            InvalidArgument,
            message,
        );
    }
    assert_eq!(
        target.received().len(),
        1,
        "a refused use reached the target"
    );

    // The grant leaves the file: the next call is refused, with no restart.
    let write = |grants: &[(&str, &str, &str)]| {
        std::fs::write(
            runtime.grants_file(),
            grants_file(&operations, grants).to_string(),
        )
        .unwrap();
    };
    write(&all[2..]);
    assert_status(
        use_operation(port, &reader, "charge", &amount).await,
        PermissionDenied,
        &not_granted("charge"),
    );
    assert!(granted_operations(port, &reader).await.unwrap().is_empty());
    assert_eq!(
        ids(granted_operations(port, &other).await.unwrap()),
        ["refund"]
    );

    // From a file that grants, one that is no longer valid and one that is
    // missing each grant nothing to anyone.
    const UNREADABLE: &str = "the Vault grants of this runtime cannot be read; nothing is granted";
    for is_missing in [false, true] {
        write(&all[2..]);
        assert_eq!(
            ids(granted_operations(port, &other).await.unwrap()),
            ["refund"]
        );
        if is_missing {
            std::fs::remove_file(runtime.grants_file()).unwrap();
        } else {
            std::fs::write(runtime.grants_file(), "{").unwrap();
        }
        for _ in 0..2 {
            assert_status(
                granted_operations(port, &other).await,
                FailedPrecondition,
                UNREADABLE,
            );
            assert_status(
                use_operation(port, &other, "refund", &[]).await,
                FailedPrecondition,
                UNREADABLE,
            );
        }
    }
    assert_eq!(target.received().len(), 1);

    // The owner's file returns, and so do its grants.
    write(&all);
    let paid = use_operation(port, &reader, "charge", &amount)
        .await
        .unwrap();
    assert_eq!(paid.status, 201);
    assert_eq!(target.received().len(), 2);

    // The runtime parsed the file again once for each change, and reported
    // each state in which it could grant nothing once.
    let log = runtime.daemon.stop().await;
    for (line, count) in [
        ("Vault grants read again", 3),
        ("Vault grants file is not valid; nothing is granted", 1),
        ("Vault grants file cannot be read; nothing is granted", 1),
    ] {
        assert_eq!(log.matches(line).count(), count, "{line}: {log}");
    }
    assert!(!log.contains(&canary), "the runtime log carried the secret");
}

/// A use reports what happened at the target: nothing sent, an answer, or an
/// outcome that is not known. The secret goes to the granted target only, and
/// comes back in no part of the answer.
#[tokio::test]
#[ignore = "requires NEXUS_VAULT_PLUGIN_DIR containing the signed release library"]
async fn signed_vault_use_sends_the_secret_to_its_target_and_returns_only_named_parts() {
    use tonic::Code::{FailedPrecondition, Unknown};
    let (target, origin) = Target::start().await;
    let (hangup, heard) = raw_target(b"", false).await;
    let (stalled, stalled_heard) = raw_target(b"", true).await;
    let (cut, _) = raw_target(
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 64\r\n\r\n{\"id\":",
        false,
    )
    .await;
    let closed = format!("http://127.0.0.1:{}", free_port());
    // https targets: one whose certificate the runtime's roots issued, one from
    // another authority, and one issued for another name.
    let roots = TargetCa::new();
    let (trusted, trusted_heard) = tls_target(roots.server("127.0.0.1")).await;
    let (untrusted, untrusted_heard) = tls_target(TargetCa::new().server("127.0.0.1")).await;
    let (misnamed, misnamed_heard) = tls_target(roots.server("elsewhere.example")).await;
    let trust = tempfile::tempdir().unwrap();
    let roots_file = trust.path().join("roots.pem");
    std::fs::write(&roots_file, &roots.pem).unwrap();
    // A proxy the environment names for http, for https and for both. A use
    // never goes through a proxy, so it must see no connection.
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let proxied = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&proxied);
    tokio::spawn(async move {
        while proxy.accept().await.is_ok() {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let mut echo = operation("echo", "POST", &origin, "/v1/charge");
    echo["response"] = serde_json::json!({
        "headers": ["X-Echo", "X-Request-Id"],
        "jsonFields": ["/echo/authorization", "/echo", "/id"],
    });
    let mut key = operation("key", "GET", &origin, "/v1/charge");
    key["header"] = serde_json::json!("X-Api-Key");
    key.as_object_mut().unwrap().remove("scheme");
    let mut large = operation("large", "GET", &origin, "/v1/large");
    large["response"] = serde_json::json!({"headers": [], "jsonFields": ["/id"], "maxBytes": 64});
    let mut text = operation("text", "GET", &origin, "/v1/text");
    text["response"] = serde_json::json!({"headers": [], "jsonFields": ["/id"]});
    let mut moved = operation("moved", "GET", &origin, "/v1/moved");
    moved["response"] = serde_json::json!({"headers": ["Location"], "jsonFields": []});
    let mut short = operation("cut", "GET", &cut, "/");
    short["response"] = serde_json::json!({"headers": [], "jsonFields": ["/id"]});
    let mut secured = operation("secured", "GET", &trusted, "/v1/secured");
    secured["response"] = serde_json::json!({"headers": [], "jsonFields": ["/id"]});
    // Operations whose secret is another one, or none.
    let with_secret = |key: &str| {
        let mut operation = operation(key, "POST", &origin, "/v1/charge");
        operation["ref"] = serde_json::json!(format!("live/{key}"));
        operation["response"] =
            serde_json::json!({"headers": [], "jsonFields": ["/echo/authorization"]});
        operation
    };
    let operations = [
        echo,
        key,
        large,
        text,
        moved,
        short,
        secured,
        operation("untrusted", "GET", &untrusted, "/"),
        operation("misnamed", "GET", &misnamed, "/"),
        with_secret("absent"),
        with_secret("empty"),
        with_secret("lines"),
        with_secret("quoted"),
        operation("closed", "GET", &closed, "/"),
        operation("hangup", "GET", &hangup, "/"),
        operation("stalled", "GET", &stalled, "/"),
        // An address reserved for documentation: nothing answers there.
        operation("far", "GET", "https://192.0.2.1", "/"),
    ];
    let grants: Vec<_> = operations
        .iter()
        .map(|operation| ("session-reader", operation["id"].as_str().unwrap(), LATER))
        .collect();
    let runtime = VaultRuntime::start(
        Some(&grants_file(&operations, &grants)),
        &[
            ("HTTP_PROXY", proxy_url.as_str()),
            ("http_proxy", proxy_url.as_str()),
            ("HTTPS_PROXY", proxy_url.as_str()),
            ("https_proxy", proxy_url.as_str()),
            ("ALL_PROXY", proxy_url.as_str()),
            ("all_proxy", proxy_url.as_str()),
            ("NO_PROXY", ""),
            ("no_proxy", ""),
            ("SSL_CERT_FILE", roots_file.to_str().unwrap()),
            ("SSL_CERT_DIR", ""),
        ],
    )
    .await;
    let port = runtime.port;
    let reader = runtime.agent("session-reader");
    let canary = runtime.store_canary().await;

    // The target echoes the credential. The named parts that carry it are
    // withheld; the others are returned.
    let echoed = use_operation(port, &reader, "echo", &[]).await.unwrap();
    assert_eq!(echoed.status, 201);
    assert_eq!(echoed.headers, strings([("x-request-id", "req-7")]));
    assert_eq!(echoed.json_fields, strings([("/id", "\"ch_1\"")]));
    assert_eq!(echoed.withheld, ["X-Echo", "/echo/authorization", "/echo"]);
    assert!(!format!("{echoed:?}").contains(&canary), "{echoed:?}");

    // A header without a scheme carries the bare secret; no body is sent.
    let keyed = use_operation(port, &reader, "key", &[]).await.unwrap();
    assert_eq!(keyed.status, 201);
    let received = target.received();
    assert_eq!(received.len(), 2, "{received:?}");
    assert_eq!(received[0].authorization, Some(format!("Bearer {canary}")));
    assert_eq!(received[0].host.as_deref(), origin.strip_prefix("http://"));
    assert_eq!(
        (
            received[1].method.as_str(),
            received[1].api_key.as_deref(),
            received[1].authorization.as_deref(),
            received[1].content_type.as_deref(),
            received[1].body.as_str(),
        ),
        ("GET", Some(canary.as_str()), None, None, "")
    );

    let large = use_operation(port, &reader, "large", &[]).await.unwrap();
    assert_eq!(
        (large.status, large.json(), large.json_fields.len()),
        (200, JsonFields::BodyTooLarge, 0)
    );
    // A body that is not JSON, and one the target cut short.
    for id in ["text", "cut"] {
        let unread = use_operation(port, &reader, id, &[]).await.unwrap();
        assert_eq!(
            (unread.status, unread.json(), unread.json_fields.len()),
            (200, JsonFields::BodyUnreadable, 0),
            "{id}"
        );
    }

    // A redirect is an answer, not a second request.
    let moved = use_operation(port, &reader, "moved", &[]).await.unwrap();
    assert_eq!(moved.status, 302);
    assert_eq!(
        moved.headers,
        strings([("location", format!("{origin}/v1/elsewhere").as_str())])
    );
    let received = target.received();
    assert_eq!(received.len(), 5, "{received:?}");
    assert_eq!(received[4].path, "/v1/moved");

    // An https target is verified, and its request carries the secret and the
    // origin's host.
    let answered = use_operation(port, &reader, "secured", &[]).await.unwrap();
    assert_eq!(
        (answered.status, answered.json_fields.clone()),
        (200, strings([("/id", "\"tls\"")]))
    );
    let heads = trusted_heard.lock().unwrap().clone();
    assert_eq!(heads.len(), 1, "{heads:?}");
    let head = heads[0].to_ascii_lowercase();
    assert!(head.starts_with("get /v1/secured http/1.1\r\n"), "{head}");
    assert!(
        head.contains(&format!("\r\nauthorization: bearer {canary}\r\n")),
        "{head}"
    );
    let authority = trusted.strip_prefix("https://").unwrap();
    assert!(
        head.contains(&format!("\r\nhost: {authority}\r\n")),
        "{head}"
    );

    // A secret with characters JSON text escapes is still found in a field.
    let quoted = format!("q\"uo\\te-{port}");
    runtime.store("quoted", &quoted).await;
    let returned = use_operation(port, &reader, "quoted", &[]).await.unwrap();
    assert_eq!(returned.status, 201);
    assert_eq!(returned.withheld, ["/echo/authorization"]);
    assert!(returned.json_fields.is_empty(), "{returned:?}");
    let received = target.received();
    assert_eq!(received.len(), 6, "{received:?}");
    assert_eq!(received[5].authorization, Some(format!("Bearer {quoted}")));

    // Without a secret a header can carry, or a reachable target, nothing is
    // sent.
    runtime.store("empty", "").await;
    runtime.store("lines", "first\nsecond").await;
    for (id, refusal) in [
        (
            "absent",
            "the secret of operation `absent` cannot be read from the Vault",
        ),
        ("empty", "the secret of operation `empty` is empty"),
        (
            "lines",
            "operation `lines`: its secret cannot be carried in an HTTP header",
        ),
        (
            "closed",
            "operation `closed`: its target could not be reached; nothing was sent",
        ),
        (
            "untrusted",
            "operation `untrusted`: its target could not be reached; nothing was sent",
        ),
        (
            "misnamed",
            "operation `misnamed`: its target could not be reached; nothing was sent",
        ),
    ] {
        assert_status(
            use_operation(port, &reader, id, &[]).await,
            FailedPrecondition,
            refusal,
        );
    }
    assert_eq!(target.received().len(), 6);
    for heads in [&untrusted_heard, &misnamed_heard] {
        assert!(
            heads.lock().unwrap().is_empty(),
            "an https target that failed verification was sent a request"
        );
    }

    // A target that takes the request and does not answer leaves the outcome
    // unknown: the request had arrived. One that hangs up says so at once; one
    // that stalls, when the request's deadline passes. A target that cannot be
    // connected to is given up on sooner, and nothing was sent to it.
    let unknown = |id: &str| {
        format!("operation `{id}`: the request may have been performed; its outcome is unknown")
    };
    assert_status(
        use_operation(port, &reader, "hangup", &[]).await,
        Unknown,
        &unknown("hangup"),
    );
    let within = |seconds: u64, id: &'static str| {
        let reader = &reader;
        async move {
            tokio::time::timeout(
                Duration::from_secs(seconds),
                use_operation(port, reader, id, &[]),
            )
            .await
            .unwrap_or_else(|_| panic!("`{id}` was not given up on within {seconds} s"))
        }
    };
    let (stalled, far) = tokio::join!(within(45, "stalled"), within(25, "far"));
    assert_status(stalled, Unknown, &unknown("stalled"));
    assert_status(
        far,
        FailedPrecondition,
        "operation `far`: its target could not be reached; nothing was sent",
    );
    for heard in [&heard, &stalled_heard] {
        assert!(
            String::from_utf8_lossy(&heard.lock().unwrap()).contains(&format!("Bearer {canary}")),
            "the request did not reach the target that did not answer"
        );
    }

    assert_eq!(
        proxied.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a use connected to the proxy the environment names"
    );
    assert!(
        !runtime.daemon.log_contains(&canary),
        "the runtime log carried the secret"
    );
}

/// A grants file that is not valid stops the runtime before it touches the
/// owner's storage, and the refusal names what is at fault.
#[tokio::test]
async fn a_vault_grants_file_that_is_not_valid_fails_before_touching_owner_storage() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("credential");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let charge = operation("charge", "POST", "https://api.example.com", "/v1/charge");
    // The valid file also holds each form of a loopback origin.
    let valid = grants_file(
        &[
            charge.clone(),
            operation("local-name", "GET", "http://localhost:8080", "/"),
            operation("local-v6", "GET", "http://[::1]:8080", "/"),
        ],
        &[("session-reader", "charge", LATER)],
    );
    // The valid file with the member at `pointer` set to `value`.
    let with = |pointer: &str, value: serde_json::Value| {
        let (parent, member) = pointer.rsplit_once('/').unwrap();
        let mut file = valid.clone();
        file.pointer_mut(parent).unwrap()[member] = value;
        file
    };
    let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
    let origin = "operation `charge`: origin must be scheme://host[:port] using https, or http \
                  only to a loopback host";
    let path = "operation `charge`: path must start with `/` and contain no `..`, `?` or `#`";
    let carried = "operation `charge`: path must be one an HTTP request line can carry; \
                   percent-encode other characters";
    let max_bytes = "operation `charge`: response.maxBytes must be an integer from 1 to 65536";
    let secret = "operation `charge`: ref must be exactly `namespace/key`";
    let header = "operation `charge`: header must be an HTTP token other than Host";
    let returned = "must be an HTTP token other than Set-Cookie";
    let anchors = "operation `charge`: body `amount`: pattern must start with `^` and end with `$`";
    let agent = ": agent is not a valid identity";
    let cases = [
        (with("/version", json("2")), "version must be 1"),
        (
            with("/owner", json(r#""bob""#)),
            "the file is for owner `bob`, this runtime belongs to `alice`",
        ),
        (with("/unknown", json("1")), "unknown field `unknown`"),
        (
            with("/operations/0/unknown", json("1")),
            "unknown field `unknown`",
        ),
        (
            with("/operations/0/kind", json(r#""exec""#)),
            "unknown variant `exec`",
        ),
        (
            with("/operations/0/id", json(r#""Charge""#)),
            "operation `Charge`: id must match ^[a-z0-9][a-z0-9_-]{0,63}$",
        ),
        (
            with("/operations/0/id", json(r#""charge!""#)),
            "operation `charge!`: id must match",
        ),
        (
            with("/operations/0/id", serde_json::json!("a".repeat(65))),
            "`: id must match",
        ),
        (with("/operations/0/ref", json(r#""live""#)), secret),
        (with("/operations/0/ref", json(r#""/key""#)), secret),
        (with("/operations/0/ref", json(r#""live/""#)), secret),
        (with("/operations/0/ref", json(r#""live/a/b""#)), secret),
        (
            with("/operations/0/method", json(r#""TRACE""#)),
            "operation `charge`: method must be one of GET, POST, PUT, PATCH, DELETE",
        ),
        (
            with("/operations/0/origin", json(r#""http://api.example.com""#)),
            origin,
        ),
        (
            with(
                "/operations/0/origin",
                json(r#""https://user@api.example.com""#),
            ),
            origin,
        ),
        (
            with(
                "/operations/0/origin",
                json(r#""https://api.example.com/""#),
            ),
            origin,
        ),
        (
            with(
                "/operations/0/origin",
                json(r#""https://api.example.com/v1""#),
            ),
            origin,
        ),
        (
            with(
                "/operations/0/origin",
                json(r#""https://:pw@api.example.com""#),
            ),
            origin,
        ),
        (
            with(
                "/operations/0/origin",
                json(r#""https://api.example.com?x=1""#),
            ),
            origin,
        ),
        (
            with(
                "/operations/0/origin",
                json(r#""https://api.example.com#f""#),
            ),
            origin,
        ),
        (
            with("/operations/0/origin", json(r#""ftp://api.example.com""#)),
            origin,
        ),
        (
            with("/operations/0/origin", json(r#""http://10.0.0.1:8080""#)),
            origin,
        ),
        (
            with(
                "/operations/0/origin",
                json(r#""https://api.example.com:""#),
            ),
            origin,
        ),
        (
            with("/operations/0/origin", json(r#""https://bücher.example""#)),
            origin,
        ),
        (with("/operations/0/path", json(r#""v1/charge""#)), path),
        (with("/operations/0/path", json(r#""/v1/../admin""#)), path),
        (
            with("/operations/0/path", json(r#""/v1/charge?to=x""#)),
            path,
        ),
        (with("/operations/0/path", json(r#""/v1/charge#f""#)), path),
        (with("/operations/0/path", json(r#""/v1/a b""#)), carried),
        (with("/operations/0/path", json(r#""/v1/<a>""#)), carried),
        (with("/operations/0/path", json(r#""/v1/bücher""#)), carried),
        (with("/operations/0/path", json(r#""/v1/\u007f""#)), carried),
        (with("/operations/0/header", json(r#""Host""#)), header),
        (with("/operations/0/header", json(r#""X Api""#)), header),
        (
            with("/operations/0/header", json(r#""Content-Length""#)),
            header,
        ),
        (
            with("/operations/0/header", json(r#""Transfer-Encoding""#)),
            header,
        ),
        (
            with("/operations/0/header", json(r#""Connection""#)),
            header,
        ),
        (
            with("/operations/0/scheme", json(r#""Bearer token""#)),
            "operation `charge`: scheme must be an HTTP token",
        ),
        (
            with("/operations/0/redirect", json(r#""follow""#)),
            "operation `charge`: redirect must be \"deny\"",
        ),
        (
            with("/operations/0/response/headers", json(r#"["Set-Cookie"]"#)),
            "operation `charge`: response.headers `Set-Cookie` must be an HTTP token other than",
        ),
        (
            with("/operations/0/response/headers", json(r#"["X Echo"]"#)),
            returned,
        ),
        (
            with(
                "/operations/0/response/headers",
                json(r#"["Authorization"]"#),
            ),
            returned,
        ),
        (
            with(
                "/operations/0/response/headers",
                json(r#"["Proxy-Authorization"]"#),
            ),
            returned,
        ),
        (
            with("/operations/0/response/headers", json(r#"["Cookie"]"#)),
            returned,
        ),
        (
            with("/operations/0/response/unknown", json("1")),
            "unknown field `unknown`",
        ),
        (
            with("/operations/0/response/jsonFields", json(r#"["id"]"#)),
            "operation `charge`: response.jsonFields `id` must be a JSON Pointer",
        ),
        (
            with("/operations/0/response/jsonFields", json(r#"["/a~2b"]"#)),
            "operation `charge`: response.jsonFields `/a~2b` must be a JSON Pointer",
        ),
        (
            with("/operations/0/response/maxBytes", json("0")),
            max_bytes,
        ),
        (
            with("/operations/0/response/maxBytes", json("65537")),
            max_bytes,
        ),
        (
            with("/operations/0/body", json(r#"{"amount": "[0-9]+$"}"#)),
            anchors,
        ),
        (
            with("/operations/0/body", json(r#"{"amount": "^[0-9]+"}"#)),
            anchors,
        ),
        (
            with("/operations/0/body", json(r#"{"amount": "^[0-9$"}"#)),
            "operation `charge`: body `amount`: pattern does not compile",
        ),
        (
            with(
                "/operations",
                serde_json::json!([charge.clone(), charge.clone()]),
            ),
            "operation id `charge` is not unique",
        ),
        (
            with("/grants/0/operation", json(r#""refund""#)),
            "grant of `refund` to `session-reader`: no such operation is defined",
        ),
        (
            with("/grants/0/agent", json(r#""alice""#)),
            "grant of `charge` to `alice`: a grant names an agent, not the owner",
        ),
        (with("/grants/0/agent", json(r#""""#)), agent),
        (
            with("/grants/0/agent", serde_json::json!("a".repeat(257))),
            agent,
        ),
        (
            with("/grants/0/agent", serde_json::json!("bell\u{7}agent")),
            agent,
        ),
        (
            with("/grants/0/unknown", json("1")),
            "unknown field `unknown`",
        ),
        (
            with("/grants/0/expiresAt", json(r#""tomorrow""#)),
            "grant of `charge` to `session-reader`: expiresAt must be an RFC 3339 timestamp",
        ),
        (
            with(
                "/grants",
                serde_json::json!([valid["grants"][0], valid["grants"][0]]),
            ),
            "grant of `charge` to `session-reader`: the grant is repeated",
        ),
    ];
    // A valid file gets as far as the listener, so each start binds a port
    // this test picked.
    let bind = format!("127.0.0.1:{}", free_port());
    let serve = |data: &Path, grants: &Path| {
        Daemon::spawn(
            &[
                "--data-dir",
                data.to_str().unwrap(),
                "--bind-addr",
                &bind,
                "serve-user",
                "--owner",
                "alice",
                "--credential",
                credential.to_str().unwrap(),
                "--crl-endpoint",
                issuer.address(),
                "--vault-grants",
                grants.to_str().unwrap(),
            ],
            &[("RUST_LOG", LOG_FILTER)],
        )
    };
    for (index, (file, fault)) in cases.into_iter().enumerate() {
        let data = root.path().join(format!("data-{index}"));
        let grants = root.path().join(format!("grants-{index}.json"));
        std::fs::write(&grants, file.to_string()).unwrap();
        let log = serve(&data, &grants)
            .wait_exit(BUDGET)
            .await
            .expect("a grants file that is not valid must refuse startup");
        assert!(!data.exists(), "case {index} touched storage: {log}");
        assert!(log.contains("Vault grants: "), "case {index}: {log}");
        assert!(log.contains(fault), "case {index} ({fault}): {log}");
    }

    let data = root.path().join("data-missing");
    let log = serve(&data, &root.path().join("no-such-file.json"))
        .wait_exit(BUDGET)
        .await
        .expect("a missing grants file must refuse startup");
    assert!(!data.exists(), "{log}");
    assert!(log.contains("Vault grants: read "), "{log}");

    // A valid file needs the Vault it grants the use of.
    let grants = root.path().join("grants-valid.json");
    std::fs::write(&grants, valid.to_string()).unwrap();
    let log = serve(&root.path().join("data-valid"), &grants)
        .wait_exit(BUDGET)
        .await
        .expect("grants without a Vault plugin must refuse startup");
    assert!(
        log.contains("--vault-grants needs a Vault plugin in --plugin-dir"),
        "{log}"
    );
}

#[tokio::test]
#[ignore = "requires NEXUS_VAULT_PLUGIN_DIR containing the signed release library"]
async fn signed_vault_on_the_control_plane_refuses_a_user_runtime_identity() {
    let plugins = std::env::var("NEXUS_VAULT_PLUGIN_DIR").unwrap();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("root-data");
    let identity = root.path().join("identity");
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let (_, hash) = nexus_raft::transport::generate_join_token(&ca).unwrap();
    common::write_tls_bundle(&data, 1, &ca, &ca_key, &hash);
    let port = common::free_port_pair();
    let address = format!("127.0.0.1:{port}");
    let mut daemon = Daemon::spawn(
        &[
            "--data-dir",
            data.to_str().unwrap(),
            "--identity-dir",
            identity.to_str().unwrap(),
            "--plugin-dir",
            &plugins,
            "--bind-addr",
            &address,
        ],
        &[
            ("RUST_LOG", LOG_FILTER),
            ("NEXUS_CLUSTER_INIT", "control-data"),
            ("NEXUS_API_KEY_SECRET", "synthetic-control-plane-secret"),
            ("NEXUS_ADVERTISE_ADDR", &address),
        ],
    );
    daemon
        .wait_for_log("VFS data plane ready", BUDGET)
        .await
        .unwrap();
    let mut operator = bundle(
        &root.path().join("operator"),
        "operator",
        "alice",
        &ca,
        &std::fs::read(data.join("tls/node.pem")).unwrap(),
        &std::fs::read(data.join("tls/node-key.pem")).unwrap(),
    );
    operator.server_name = "nexus-node".into();
    let mut privileged = dial_client(port, &operator).await.unwrap();
    let request = || CallRequest {
        method: "password-vault.secret_list".into(),
        ..Default::default()
    };
    let positive = privileged.call(request()).await.unwrap().into_inner();
    assert!(!positive.is_error, "{positive:?}");
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let mut runtime = bundle(
        &root.path().join("runtime"),
        "runtime-alice",
        "alice",
        &ca,
        &cert,
        &key,
    );
    runtime.server_name = operator.server_name.clone();
    let mut unprivileged = dial_client(port, &runtime).await.unwrap();
    let refused = unprivileged.call(request()).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied);
    list_vault_metadata(port, &operator).await.unwrap();
    let refused = list_vault_metadata(port, &runtime).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied);
    let positive = privileged.call(request()).await.unwrap().into_inner();
    assert!(!positive.is_error, "{positive:?}");
}

#[tokio::test]
async fn owner_boundary_stream_history_and_memory_survive_a_real_process_restart() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (server_cert, server_key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential_dir = root.path().join("server-credential");
    bundle(
        &credential_dir,
        "runtime-alice",
        "alice",
        &ca,
        &server_cert,
        &server_key,
    );
    let (alice_cert, alice_key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let alice = bundle(
        &root.path().join("alice"),
        "session-alice",
        "alice",
        &ca,
        &alice_cert,
        &alice_key,
    );
    let (bob_cert, bob_key) =
        generate_session_agent_cert("session-bob", "bob", 300, &ca, &ca_key).unwrap();
    let mut bob = bundle(
        &root.path().join("bob"),
        "session-bob",
        "bob",
        &ca,
        &bob_cert,
        &bob_key,
    );
    bob.server_name = alice.server_name.clone();
    let data = root.path().join("data");
    let port = free_port();
    let mut daemon = start(&data, &credential_dir, "alice", port, issuer.address());
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut owner = Vfs::connect_as_agent(port, &alice, BUDGET).await;
    owner
        .write_file(
            "/agents/agent-a/memory/MEMORY.md",
            b"durable-agent-memory",
            "",
        )
        .await
        .unwrap();
    owner
        .create_stream("/sessions/original-id/transcript.jsonl", "")
        .await
        .unwrap();
    owner
        .stream_write(
            "/sessions/original-id/transcript.jsonl",
            b"original-history\n",
            "",
        )
        .await
        .unwrap();
    // A valid foreign-owner certificate completes mTLS, but cannot pass the owner gate.
    let mut other_owner = dial_client(port, &bob).await.unwrap();
    let refusal = other_owner
        .read(ReadRequest {
            path: "/agents/agent-a/memory/MEMORY.md".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_owner_refusal(refusal.is_error, &refusal.error_payload);
    let refusal = other_owner
        .call(CallRequest {
            method: "managed_agent.cancel_v1".into(),
            payload: br#"{"session_id":"original-id"}"#.to_vec(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
    assert_eq!(
        refusal.message(),
        "request does not belong to this user runtime"
    );
    assert!(!data.join("tls/ca-key.pem").exists());
    assert!(!data.join("tls/api-key-secret").exists());
    assert!(data.join(".node_id").exists());
    let original_node = std::fs::read(data.join(".node_id")).unwrap();
    drop(other_owner);
    drop(owner);
    drop(daemon);

    let mut daemon = start(&data, &credential_dir, "alice", port, issuer.address());
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut owner = Vfs::connect_as_agent(port, &alice, BUDGET).await;
    assert_eq!(std::fs::read(data.join(".node_id")).unwrap(), original_node);
    assert_eq!(
        owner
            .read_file("/agents/agent-a/memory/MEMORY.md", "")
            .await
            .unwrap(),
        b"durable-agent-memory"
    );
    assert_eq!(
        owner
            .stream_collect_all("/sessions/original-id/transcript.jsonl", "")
            .await
            .unwrap(),
        b"original-history\n"
    );
    drop(owner);
    // The first run was killed; this one is asked to stop and exits cleanly.
    daemon.stop().await;

    let (bob_server, bob_server_key) =
        generate_user_runtime_cert("runtime-bob", "bob", 300, &ca, &ca_key).unwrap();
    bundle(
        &credential_dir,
        "runtime-bob",
        "bob",
        &ca,
        &bob_server,
        &bob_server_key,
    );
    let mut mismatch = start(&data, &credential_dir, "bob", port, issuer.address());
    let log = mismatch
        .wait_exit(BUDGET)
        .await
        .expect("wrong owner must fail boot");
    assert!(
        log.contains("data directory belongs to another owner"),
        "{log}"
    );
}

/// A client that neither closes its connection nor answers keeps the
/// server's own shutdown waiting. The runtime gives that wait the grace
/// period and then closes its zones: it exits cleanly, says why it did not
/// wait longer, and its next start serves what the first run acknowledged.
#[tokio::test]
async fn a_client_that_keeps_its_connection_open_does_not_keep_the_runtime_from_stopping() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (server_cert, server_key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential_dir = root.path().join("server-credential");
    bundle(
        &credential_dir,
        "runtime-alice",
        "alice",
        &ca,
        &server_cert,
        &server_key,
    );
    let (alice_cert, alice_key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let alice = bundle(
        &root.path().join("alice"),
        "session-alice",
        "alice",
        &ca,
        &alice_cert,
        &alice_key,
    );
    let data = root.path().join("data");
    let port = free_port();
    let memory = "/agents/agent-a/memory/MEMORY.md";
    let mut daemon = start(&data, &credential_dir, "alice", port, issuer.address());
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();

    // The client's runtime is kept and no longer driven: its connection stays
    // open, and nothing the server sends on it is read.
    let credential = alice.clone();
    let silent = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = runtime.block_on(async {
            let mut client = Vfs::connect_as_agent(port, &credential, BUDGET).await;
            client
                .write_file(memory, b"acknowledged", "")
                .await
                .unwrap();
            client
        });
        (runtime, client)
    })
    .await
    .unwrap();

    let log = daemon.stop().await;
    assert!(
        log.contains("user runtime stops with client connections still open"),
        "{log}"
    );
    tokio::task::spawn_blocking(move || drop(silent))
        .await
        .unwrap();

    let mut daemon = start(&data, &credential_dir, "alice", port, issuer.address());
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut owner = Vfs::connect_as_agent(port, &alice, BUDGET).await;
    assert_eq!(owner.read_file(memory, "").await.unwrap(), b"acknowledged");
    drop(owner);
    daemon.stop().await;
}

#[tokio::test]
async fn boot_refuses_cluster_authority_and_a_client_only_identity_before_creating_data() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    let credential_dir = root.path().join("credential");
    bundle(&credential_dir, "runtime-alice", "alice", &ca, &cert, &key);
    for (index, flags) in [
        vec!["--no-tls"],
        vec!["--insecure-no-auth"],
        vec!["--accept-enrollments"],
        vec!["--cluster-init", "other-zone"],
        vec![],
    ]
    .into_iter()
    .enumerate()
    {
        let data = root.path().join(format!("rejected-{index}"));
        let mut args = vec![
            "--data-dir",
            data.to_str().unwrap(),
            "serve-user",
            "--owner",
            "alice",
            "--credential",
            credential_dir.to_str().unwrap(),
            "--crl-endpoint",
            issuer.address(),
        ];
        args.extend(flags);
        let env = if index == 4 {
            vec![("NEXUS_API_KEY_SECRET", "unexpected-cluster-authority")]
        } else {
            vec![]
        };
        let mut rejected = Daemon::spawn(&args, &env);
        let log = rejected.wait_exit(BUDGET).await.unwrap();
        assert!(
            log.contains("serve-user requires a fixed owner, external credential and durable storage with authenticated listeners"),
            "{log}"
        );
        assert!(
            !data.exists(),
            "invalid options must not initialize durable storage"
        );
    }
    for flag in ["--peers", "--advertise-addr"] {
        let data = root.path().join(flag.trim_start_matches('-'));
        let mut rejected = Daemon::spawn(
            &[
                "--data-dir",
                data.to_str().unwrap(),
                flag,
                "127.0.0.1:2126",
                "serve-user",
                "--owner",
                "alice",
                "--credential",
                credential_dir.to_str().unwrap(),
                "--crl-endpoint",
                issuer.address(),
            ],
            &[("RUST_LOG", LOG_FILTER)],
        );
        let log = rejected.wait_exit(BUDGET).await.unwrap();
        assert!(
            log.contains("peer routing requires a signed replica identity"),
            "{log}"
        );
        assert!(
            !data.exists(),
            "ordinary identity must refuse peer options before storage"
        );
    }
    let (cert, key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    bundle(&credential_dir, "session-alice", "alice", &ca, &cert, &key);
    let data = root.path().join("client-only");
    let mut rejected = start(
        &data,
        &credential_dir,
        "alice",
        free_port(),
        issuer.address(),
    );
    let log = rejected.wait_exit(BUDGET).await.unwrap();
    assert!(
        log.contains("another owner or lacks server capability"),
        "{log}"
    );
    assert!(!data.exists());
}

#[tokio::test]
async fn restart_with_expired_identity_waits_for_renewal_without_losing_owner_data() {
    expired_runtime_restart(false).await;
}

#[tokio::test]
async fn replica_restart_with_expired_identity_recovers_after_renewal() {
    expired_runtime_restart(true).await;
}

async fn expired_runtime_restart(is_replica: bool) {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let runtime_certificate = |validity| {
        if is_replica {
            nexus_raft::transport::generate_user_replica_cert(
                "runtime-alice",
                "alice",
                31,
                validity,
                &ca,
                &ca_key,
            )
            .unwrap()
        } else {
            generate_user_runtime_cert("runtime-alice", "alice", validity, &ca, &ca_key).unwrap()
        }
    };
    let (cert, key) = runtime_certificate(300);
    let credential_dir = root.path().join("server-credential");
    bundle(&credential_dir, "runtime-alice", "alice", &ca, &cert, &key);
    let (client_cert, client_key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let client = bundle(
        &root.path().join("client"),
        "session-alice",
        "alice",
        &ca,
        &client_cert,
        &client_key,
    );
    let data = root.path().join("data");
    let port = free_port();
    let mut daemon = start(&data, &credential_dir, "alice", port, issuer.address());
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut connected = Vfs::connect_as_agent(port, &client, BUDGET).await;
    connected
        .write_file(
            "/agents/agent-a/memory/MEMORY.md",
            b"retained-owner-memory",
            "",
        )
        .await
        .unwrap();
    let original_node = std::fs::read(data.join(".node_id")).unwrap();
    drop(connected);
    drop(daemon);

    let (expired, expired_key) = runtime_certificate(1);
    let expires_at = transport::peer_identity::not_after_unix_from_pem(&expired).unwrap();
    bundle(
        &credential_dir,
        "runtime-alice",
        "alice",
        &ca,
        &expired,
        &expired_key,
    );
    while std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        <= expires_at as u64
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut daemon = start(&data, &credential_dir, "alice", port, issuer.address());
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    assert!(
        dial_client(port, &client).await.is_err(),
        "bootstrap must not make expired server authority usable"
    );
    let (renewed, renewed_key) = runtime_certificate(300);
    bundle(
        &credential_dir,
        "runtime-alice",
        "alice",
        &ca,
        &renewed,
        &renewed_key,
    );
    daemon
        .wait_for_log("runtime server identity rotated", BUDGET)
        .await
        .unwrap();
    let mut connected = Vfs::connect_as_agent(port, &client, BUDGET).await;
    assert_eq!(std::fs::read(data.join(".node_id")).unwrap(), original_node);
    assert_eq!(
        connected
            .read_file("/agents/agent-a/memory/MEMORY.md", "")
            .await
            .unwrap(),
        b"retained-owner-memory"
    );
}

#[tokio::test]
async fn rotation_keeps_existing_connections_and_expiry_refuses_them_until_a_valid_replacement() {
    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_runtime_cert("runtime-alice", "alice", 30, &ca, &ca_key).unwrap();
    let credential_dir = root.path().join("server-credential");
    bundle(&credential_dir, "runtime-alice", "alice", &ca, &cert, &key);
    let (client_cert, client_key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let client = bundle(
        &root.path().join("client"),
        "session-alice",
        "alice",
        &ca,
        &client_cert,
        &client_key,
    );
    let port = free_port();
    let mut daemon = start(
        &root.path().join("data"),
        &credential_dir,
        "alice",
        port,
        issuer.address(),
    );
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut connected = Vfs::connect_as_agent(port, &client, BUDGET).await;
    connected
        .write_file("/memory.txt", b"original-bytes", "")
        .await
        .unwrap();
    let (replacement, replacement_key) =
        generate_user_runtime_cert("runtime-alice", "alice", 12, &ca, &ca_key).unwrap();
    bundle(
        &credential_dir,
        "runtime-alice",
        "alice",
        &ca,
        &replacement,
        &replacement_key,
    );
    daemon
        .wait_for_log("runtime server identity rotated", BUDGET)
        .await
        .unwrap();
    let mut fresh = Vfs::connect_as_agent(port, &client, BUDGET).await;
    assert_eq!(
        fresh.read_file("/memory.txt", "").await.unwrap(),
        b"original-bytes"
    );
    let (wrong_owner, wrong_key) =
        generate_user_runtime_cert("runtime-bob", "bob", 300, &ca, &ca_key).unwrap();
    bundle(
        &credential_dir,
        "runtime-bob",
        "bob",
        &ca,
        &wrong_owner,
        &wrong_key,
    );
    daemon
        .wait_for_log("runtime credential replacement refused", BUDGET)
        .await
        .unwrap();
    let deadline = std::time::Instant::now() + BUDGET;
    loop {
        match connected.read_file("/memory.txt", "").await {
            Ok(bytes) => assert_eq!(bytes, b"original-bytes"),
            Err(error) => {
                assert!(
                    error.contains("user runtime server credential expired"),
                    "{error}"
                );
                break;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "expired server must stop authorizing old connections"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        dial_client(port, &client).await.is_err(),
        "expired server must refuse a new TLS connection"
    );
    let (restored, restored_key) =
        generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key).unwrap();
    bundle(
        &credential_dir,
        "runtime-alice",
        "alice",
        &ca,
        &restored,
        &restored_key,
    );
    daemon
        .wait_for_log_count("runtime server identity rotated", 2, BUDGET)
        .await
        .unwrap();
    assert_eq!(
        connected.read_file("/memory.txt", "").await.unwrap(),
        b"original-bytes"
    );
    let mut fresh = Vfs::connect_as_agent(port, &client, BUDGET).await;
    assert_eq!(
        fresh.read_file("/memory.txt", "").await.unwrap(),
        b"original-bytes"
    );
}

#[tokio::test]
async fn rotation_preserves_the_signed_replica_identity() {
    use lib::transport_primitives::{create_peer_channel, ClientConfig, TlsConfig};
    use nexus_raft::transport::generate_user_replica_cert;

    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_replica_cert("runtime-alice", "alice", 31, 300, &ca, &ca_key).unwrap();
    let credential_dir = root.path().join("server");
    bundle(&credential_dir, "runtime-alice", "alice", &ca, &cert, &key);
    let (client_cert, client_key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let client = bundle(
        &root.path().join("client"),
        "session-alice",
        "alice",
        &ca,
        &client_cert,
        &client_key,
    );
    let config = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: ca.clone(),
            cert_pem: client_cert,
            key_pem: client_key,
        }),
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let port = free_port();
    let endpoint = format!("https://127.0.0.1:{port}");
    let mut daemon = start(
        &root.path().join("data"),
        &credential_dir,
        "alice",
        port,
        issuer.address(),
    );
    daemon
        .wait_for_log("confined user runtime ready", BUDGET)
        .await
        .unwrap();
    let mut retained = Vfs::connect_as_agent(port, &client, BUDGET).await;
    retained
        .write_file("/identity.txt", b"same-replica", "")
        .await
        .unwrap();
    let channel = create_peer_channel(&endpoint, &config, 31.try_into().unwrap())
        .await
        .unwrap();
    drop(channel);

    let (wrong, wrong_key) =
        generate_user_replica_cert("runtime-alice", "alice", 32, 300, &ca, &ca_key).unwrap();
    bundle(
        &credential_dir,
        "runtime-alice",
        "alice",
        &ca,
        &wrong,
        &wrong_key,
    );
    tokio::time::timeout(BUDGET, async {
        while !daemon.log_contains("runtime credential replacement refused")
            && !daemon.log_contains("runtime server identity rotated")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("runtime must process the projected replacement");
    let channel = create_peer_channel(&endpoint, &config, 31.try_into().unwrap())
        .await
        .expect("replacement must preserve the original signed replica on the wire");
    let reply = NexusVfsServiceClient::new(channel)
        .read(ReadRequest {
            path: "/identity.txt".into(),
            timeout_ms: 5000,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!reply.is_error);
    assert_eq!(reply.content, b"same-replica");
    assert!(daemon.log_contains("runtime credential replacement refused"));
    assert!(!daemon.log_contains("runtime server identity rotated"));

    let (renewed, renewed_key) =
        generate_user_replica_cert("runtime-alice", "alice", 31, 300, &ca, &ca_key).unwrap();
    bundle(
        &credential_dir,
        "runtime-alice",
        "alice",
        &ca,
        &renewed,
        &renewed_key,
    );
    daemon
        .wait_for_log("runtime server identity rotated", BUDGET)
        .await
        .unwrap();
    let channel = create_peer_channel(&endpoint, &config, 31.try_into().unwrap())
        .await
        .unwrap();
    let reply = NexusVfsServiceClient::new(channel)
        .read(ReadRequest {
            path: "/identity.txt".into(),
            timeout_ms: 5000,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!reply.is_error);
    assert_eq!(reply.content, b"same-replica");
    assert_eq!(
        retained.read_file("/identity.txt", "").await.unwrap(),
        b"same-replica"
    );
}

#[tokio::test]
async fn runtime_reserves_its_listener_before_creating_owner_storage() {
    use nexus_raft::transport::generate_user_replica_cert;

    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (client_cert, client_key) =
        generate_session_agent_cert("session-alice", "alice", 300, &ca, &ca_key).unwrap();
    let client = bundle(
        &root.path().join("client"),
        "session-alice",
        "alice",
        &ca,
        &client_cert,
        &client_key,
    );
    for is_replica in [false, true] {
        let profile = if is_replica { "replica" } else { "ordinary" };
        let (cert, key) = if is_replica {
            generate_user_replica_cert("runtime-alice", "alice", 31, 300, &ca, &ca_key)
        } else {
            generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key)
        }
        .unwrap();
        let credential = root.path().join(format!("credential-{profile}"));
        bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
        let data = root.path().join(format!("data-{profile}"));
        let port = free_port();
        let occupied = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        let mut rejected = start(&data, &credential, "alice", port, issuer.address());
        let log = rejected
            .wait_exit(BUDGET)
            .await
            .expect("occupied listener must refuse startup");
        let expected = if is_replica {
            "listener address already in use"
        } else {
            "bind user runtime"
        };
        assert!(
            log.contains(expected)
                && log.contains(&port.to_string())
                && !log.contains("confined user runtime ready"),
            "{log}"
        );
        assert!(
            !data.exists(),
            "{profile} touched owner storage before reserving its listener: {log}"
        );
        drop(rejected);
        drop(occupied);

        // The same identity, directory and port must work once the socket is free.
        let mut daemon = start(&data, &credential, "alice", port, issuer.address());
        daemon
            .wait_for_log("confined user runtime ready", BUDGET)
            .await
            .unwrap();
        let mut owner = Vfs::connect_as_agent(port, &client, BUDGET).await;
        owner
            .write_file("/listener-ready", profile.as_bytes(), "")
            .await
            .unwrap();
        assert_eq!(
            owner.read_file("/listener-ready", "").await.unwrap(),
            profile.as_bytes()
        );
        drop(owner);
        drop(daemon);
    }
}

#[tokio::test]
async fn replica_listener_keeps_the_owner_boundary_and_local_root_across_restart() {
    use lib::transport_primitives::{create_peer_channel, ClientConfig, TlsConfig};
    use nexus_raft::transport::{
        generate_node_cert, generate_user_replica_cert,
        proto::{
            zone_api_service_client::ZoneApiServiceClient,
            zone_transport_service_client::ZoneTransportServiceClient, GetClusterInfoRequest,
            PrepareReplicaControlReaderRequest,
        },
    };

    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let (cert, key) =
        generate_user_replica_cert("runtime-alice", "alice", 31, 300, &ca, &ca_key).unwrap();
    let credential = root.path().join("server");
    bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
    let mut clients = Vec::new();
    for owner in ["alice", "bob"] {
        let actor = format!("session-{owner}");
        let (cert, key) = generate_session_agent_cert(&actor, owner, 300, &ca, &ca_key).unwrap();
        clients.push(bundle(
            &root.path().join(owner),
            &actor,
            "alice",
            &ca,
            &cert,
            &key,
        ));
    }
    let (node_cert, node_key) = generate_node_cert(19, "root", &ca, &ca_key, &[], None).unwrap();
    let node_client = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: ca.clone(),
            cert_pem: node_cert,
            key_pem: node_key,
        }),
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let (peer_cert, peer_key) =
        generate_user_replica_cert("runtime-bob", "bob", 32, 300, &ca, &ca_key).unwrap();
    let replica_client = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: ca,
            cert_pem: peer_cert,
            key_pem: peer_key,
        }),
        ..node_client.clone()
    };
    let data = root.path().join("data");
    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    let unused_seed = format!("127.0.0.1:{}", free_port());
    let endpoint = format!("https://{bind}");
    let mut original_root = None;
    for round in 0..2 {
        let mut daemon = Daemon::spawn(
            &[
                "--data-dir",
                data.to_str().unwrap(),
                "--bind-addr",
                &bind,
                "--advertise-addr",
                &bind,
                "--peers",
                &unused_seed,
                "serve-user",
                "--owner",
                "alice",
                "--credential",
                credential.to_str().unwrap(),
                "--crl-endpoint",
                issuer.address(),
            ],
            &[("RUST_LOG", LOG_FILTER)],
        );
        daemon
            .wait_for_log("confined user runtime ready", BUDGET)
            .await
            .unwrap();
        let mut owner = Vfs::connect_as_agent(port, &clients[0], BUDGET).await;
        if round == 0 {
            owner
                .write_file("/private.txt", b"owner-local-root", "")
                .await
                .unwrap();
        }
        assert_eq!(
            owner.read_file("/private.txt", "").await.unwrap(),
            b"owner-local-root"
        );
        let mut other = dial_client(port, &clients[1]).await.unwrap();
        let refusal = other
            .read(ReadRequest {
                path: "/private.txt".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert_owner_refusal(refusal.is_error, &refusal.error_payload);
        let channel = create_peer_channel(&endpoint, &node_client, 31.try_into().unwrap())
            .await
            .unwrap();
        let mut api = ZoneApiServiceClient::new(channel);
        let info = api
            .get_cluster_info(GetClusterInfoRequest {
                zone_id: "root".into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(info.is_leader);
        let local_id = std::fs::read(data.join(".node_id")).unwrap();
        match &original_root {
            None => original_root = Some((info.node_id, local_id)),
            Some((node_id, bytes)) => {
                assert_eq!(info.node_id, *node_id);
                assert_eq!(&local_id, bytes);
            }
        }
        let refusal = api
            .get_cluster_info(GetClusterInfoRequest {
                zone_id: "unadmitted-zone".into(),
            })
            .await
            .expect_err("peer traffic cannot admit a zone");
        assert_eq!(refusal.code(), tonic::Code::NotFound);
        assert!(!data.join("unadmitted-zone").exists());
        let peer = create_peer_channel(&endpoint, &replica_client, 31.try_into().unwrap())
            .await
            .unwrap();
        let refusal = ZoneApiServiceClient::new(peer.clone())
            .get_cluster_info(GetClusterInfoRequest {
                zone_id: "root".into(),
            })
            .await
            .expect_err("a replica cannot read another owner's local root");
        assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
        let refusal = ZoneTransportServiceClient::new(peer)
            .prepare_replica_control_reader_v1(PrepareReplicaControlReaderRequest {
                zone_id: "root".into(),
            })
            .await
            .expect_err("a replica cannot acquire Node control authority");
        assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
        assert!(!data.join("tls/ca-key.pem").exists());
        drop(api);
        drop(other);
        drop(owner);
        drop(daemon);
    }
}

#[tokio::test]
async fn owner_zone_runtime_preserves_scope_and_original_journal_across_restart() {
    use kernel::kernel::vfs_proto::{
        zone_runtime_service_client::ZoneRuntimeServiceClient, GetRuntimeCapabilitiesRequest,
        GetZoneOperationRequest, ZoneCreateRequest, ZoneDeprovisionRequest, ZoneMutationHeader,
        ZoneStatusRequest, ZoneUnmountRequest,
    };
    use nexus_raft::transport::{generate_node_cert, generate_user_replica_cert};

    let root = tempfile::tempdir().unwrap();
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    let issuer = Issuer::start(&ca, &ca_key).await;
    let mut clients = Vec::new();
    for owner in ["alice", "bob"] {
        let actor = format!("session-{owner}");
        let (cert, key) = generate_session_agent_cert(&actor, owner, 300, &ca, &ca_key).unwrap();
        clients.push(bundle(
            &root.path().join(owner),
            &actor,
            "alice",
            &ca,
            &cert,
            &key,
        ));
    }
    let (node_cert, node_key) = generate_node_cert(19, "root", &ca, &ca_key, &[], None).unwrap();
    let node = bundle(
        &root.path().join("node"),
        "controller",
        "alice",
        &ca,
        &node_cert,
        &node_key,
    );
    for is_replica in [false, true] {
        let profile = if is_replica { "replica" } else { "ordinary" };
        let (cert, key) = if is_replica {
            generate_user_replica_cert("runtime-alice", "alice", 31, 300, &ca, &ca_key)
        } else {
            generate_user_runtime_cert("runtime-alice", "alice", 300, &ca, &ca_key)
        }
        .unwrap();
        let credential = root.path().join(format!("credential-{profile}"));
        bundle(&credential, "runtime-alice", "alice", &ca, &cert, &key);
        let data = root.path().join(format!("data-{profile}"));
        let port = free_port();
        let mut original_record = None;
        let mut original_node_id = None;
        for round in 0..2 {
            let mut daemon = start(&data, &credential, "alice", port, issuer.address());
            daemon
                .wait_for_log("confined user runtime ready", BUDGET)
                .await
                .unwrap();
            let mut owner =
                ZoneRuntimeServiceClient::new(dial_channel(port, &clients[0]).await.unwrap());
            let mut other =
                ZoneRuntimeServiceClient::new(dial_channel(port, &clients[1]).await.unwrap());
            let mut controller =
                ZoneRuntimeServiceClient::new(dial_channel(port, &node).await.unwrap());
            let caps = owner
                .get_runtime_capabilities(GetRuntimeCapabilitiesRequest::default())
                .await
                .unwrap()
                .into_inner();
            assert!(caps.data_plane_ready);
            assert!(caps.auth.as_ref().unwrap().armed);
            assert_eq!(caps.zone_runtime.as_ref().unwrap().journal_zone, "root");
            assert!(!caps.zone_runtime.as_ref().unwrap().deletion_protection);
            assert!(caps
                .capabilities
                .iter()
                .any(|c| c == "zone-runtime:operation-journal"));
            assert_eq!(
                caps.capabilities.iter().any(|c| c == "zone-runtime:join"),
                is_replica
            );
            assert!(!caps.capabilities.iter().any(|c| matches!(
                c.as_str(),
                "zone-runtime:create" | "zone-runtime:deprovision"
            )));
            match &original_node_id {
                None => original_node_id = Some(caps.node_id),
                Some(expected) => assert_eq!(&caps.node_id, expected),
            }
            let status = ZoneStatusRequest {
                zone_id: "root".into(),
                ..Default::default()
            };
            assert!(owner
                .zone_status(status.clone())
                .await
                .unwrap()
                .into_inner()
                .cluster
                .is_none());
            assert_eq!(
                other.zone_status(status.clone()).await.unwrap_err().code(),
                tonic::Code::PermissionDenied
            );
            assert_eq!(
                controller.zone_status(status).await.unwrap_err().code(),
                tonic::Code::PermissionDenied
            );

            let forbidden = ZoneMutationHeader {
                operation_id: "forbidden-create".into(),
                request_hash: 0,
            };
            assert_eq!(
                owner
                    .zone_create(ZoneCreateRequest {
                        zone_id: "global-data".into(),
                        mutation: Some(forbidden),
                        ..Default::default()
                    })
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
            assert_eq!(
                owner
                    .zone_deprovision(ZoneDeprovisionRequest {
                        zone_id: "global-data".into(),
                        ..Default::default()
                    })
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
            assert_eq!(
                owner
                    .get_zone_operation(GetZoneOperationRequest {
                        operation_id: "forbidden-create".into(),
                        ..Default::default()
                    })
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::NotFound
            );
            assert!(!data.join("global-data").exists());

            let request = ZoneUnmountRequest {
                parent: Some("root".into()),
                mount_path: "/missing".into(),
                mutation: Some(ZoneMutationHeader {
                    operation_id: "original-unmount".into(),
                    request_hash: 0,
                }),
                ..Default::default()
            };
            let readback = GetZoneOperationRequest {
                operation_id: "original-unmount".into(),
                ..Default::default()
            };
            if round == 1 {
                assert_eq!(
                    owner
                        .get_zone_operation(readback.clone())
                        .await
                        .unwrap()
                        .into_inner(),
                    *original_record.as_ref().unwrap()
                );
            }
            assert_eq!(
                owner.zone_unmount(request).await.unwrap_err().code(),
                tonic::Code::FailedPrecondition
            );
            let record = owner
                .get_zone_operation(readback.clone())
                .await
                .unwrap()
                .into_inner();
            assert_eq!(record.operation_id, "original-unmount");
            assert_eq!(record.error, "operation was rejected");
            match &original_record {
                None => original_record = Some(record),
                Some(expected) => assert_eq!(&record, expected),
            }
            assert_eq!(
                other.get_zone_operation(readback).await.unwrap_err().code(),
                tonic::Code::PermissionDenied
            );
            assert!(!data.join("tls/ca-key.pem").exists());
            drop(controller);
            drop(other);
            drop(owner);
            drop(daemon);
        }
    }
}
