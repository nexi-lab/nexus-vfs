//! The use of an owner's secrets by the agents of a user runtime.
//!
//! This is the one door an agent has to the Vault of a runtime: the Vault's own
//! services are reserved for the runtime's credential
//! ([`RuntimeScope::with_reserved_services`]). An agent names an operation the
//! owner granted it. The runtime reads the operation's secret from the Vault in
//! this process, sends the operation's one HTTP request and returns the parts
//! of the response the operation names. The secret leaves this module only
//! inside that request.
//!
//! The request is HTTP/1.1 on a connection opened for it, over the hyper and
//! rustls that this crate's gRPC already runs on.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use http::header::{HeaderValue, CONTENT_TYPE, HOST};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use nexus_plugin_abi::grpc::{GrpcContext, GrpcService};
use prost::Message;
use rustls::pki_types::ServerName;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tonic::{Request, Response, Status};

use crate::auth::AuthProvider;
use crate::grpc::{
    resolve_request_identity, run_blocking, wait_for_data_plane, DataPlaneReady,
    ForeignCaVerifierSlot,
};
use crate::runtime_scope::RuntimeScope;
use crate::vault_grants::{GrantBook, Grants, Operation, Target};

pub mod proto {
    tonic::include_proto!("nexus.vault.v1");
}

use proto::vault_use_service_server::{VaultUseService, VaultUseServiceServer};
use proto::{JsonFields, ListOperationsRequest, ListOperationsResponse, UseRequest, UseResponse};

/// The Vault service that holds the secrets operations carry.
pub const SECRETS_SERVICE: &str = "nexus.secrets.v1.GenericSecretsService";
const GET_SECRET: &str = "/nexus.secrets.v1.GenericSecretsService/GetSecret";
/// The longest one request may take, from connecting to the last byte read.
const USE_DEADLINE: Duration = Duration::from_secs(30);
const CONNECT_DEADLINE: Duration = Duration::from_secs(10);

/// `GetSecretRequest` of the Vault's `secrets.proto`, for the latest version.
#[derive(Clone, PartialEq, Message)]
struct GetSecretRequest {
    #[prost(string, tag = "1")]
    namespace: String,
    #[prost(string, tag = "2")]
    key: String,
}

/// The value in `GetSecretResponse` of the Vault's `secrets.proto`.
#[derive(Clone, PartialEq, Message)]
struct GetSecretResponse {
    #[prost(string, tag = "3")]
    value: String,
}

/// The bytes of a connection, with or without TLS.
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

struct VaultUse {
    auth: Arc<dyn AuthProvider>,
    ready: Arc<DataPlaneReady>,
    foreign_ca_verifier: ForeignCaVerifierSlot,
    scope: Arc<RuntimeScope>,
    book: Option<Arc<GrantBook>>,
    vault: Arc<dyn GrpcService>,
    /// Verifies an https target against the platform's trusted root
    /// certificates, which are read at the first https use.
    tls: OnceCell<TlsConnector>,
}

impl VaultUse {
    /// The agent making a request, and the grants in force for it now.
    async fn caller<T>(&self, req: &Request<T>) -> Result<(String, Arc<Grants>), Status> {
        wait_for_data_plane(&self.ready).await?;
        let ctx = resolve_request_identity(
            &self.auth,
            &self.foreign_ca_verifier,
            Some(&self.scope),
            "",
            req.extensions(),
            req.metadata(),
        )?;
        let agent = ctx
            .agent_id
            .ok_or_else(|| Status::permission_denied("Vault use requires an agent identity"))?;
        let Some(book) = self.book.clone() else {
            return Err(Status::permission_denied(
                "this runtime has no Vault grants",
            ));
        };
        let grants = run_blocking(move || book.current()).await?.ok_or_else(|| {
            Status::failed_precondition(
                "the Vault grants of this runtime cannot be read; nothing is granted",
            )
        })?;
        Ok((agent, grants))
    }

    /// Read the secret of `operation` from the Vault.
    async fn secret(&self, operation: &Operation) -> Result<String, Status> {
        let id = &operation.id;
        let vault = Arc::clone(&self.vault);
        let request = GetSecretRequest {
            namespace: operation.namespace.clone(),
            key: operation.key.clone(),
        }
        .encode_to_vec();
        let value = run_blocking(move || vault.call(GET_SECRET, &request, &GrpcContext::default()))
            .await?
            .map_err(|error| error.to_string())
            .and_then(|response| {
                GetSecretResponse::decode(response.as_slice()).map_err(|error| error.to_string())
            })
            .map_err(|error| {
                tracing::warn!(operation = id, %error, "the Vault did not return a secret");
                Status::failed_precondition(format!(
                    "the secret of operation `{id}` cannot be read from the Vault"
                ))
            })?
            .value;
        if value.is_empty() {
            return Err(Status::failed_precondition(format!(
                "the secret of operation `{id}` is empty"
            )));
        }
        Ok(value)
    }

    /// Open the connection of one use. When this fails, nothing of the request
    /// has been sent.
    async fn connect(&self, target: &Target) -> Result<SendRequest<Full<Bytes>>, String> {
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|error| error.to_string())?;
        let stream: Box<dyn Stream> = if target.is_tls {
            let name =
                ServerName::try_from(target.host.clone()).map_err(|error| error.to_string())?;
            let tls = self.tls.get_or_try_init(platform_tls).await?;
            Box::new(
                tls.connect(name, tcp)
                    .await
                    .map_err(|error| error.to_string())?,
            )
        } else {
            Box::new(tcp)
        };
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| error.to_string())?;
        // The connection carries this one request and ends with it.
        tokio::spawn(connection);
        Ok(sender)
    }

    /// Send the request of `operation` with `secret` and the admitted `body`.
    async fn perform(
        &self,
        operation: &Operation,
        secret: &str,
        body: &BTreeMap<String, String>,
    ) -> Result<UseResponse, Status> {
        let id = &operation.id;
        let not_sent =
            |what: &str| Status::failed_precondition(format!("operation `{id}`: {what}"));
        let mut credential = HeaderValue::from_str(&match &operation.scheme {
            Some(scheme) => format!("{scheme} {secret}"),
            None => secret.to_owned(),
        })
        .map_err(|_| not_sent("its secret cannot be carried in an HTTP header"))?;
        credential.set_sensitive(true);
        let mut request = http::Request::builder()
            .method(operation.method.clone())
            .uri(operation.request_target.clone())
            .header(HOST, operation.target.authority.as_str())
            .header(operation.header.as_str(), credential);
        let mut content = Bytes::new();
        if !operation.body.is_empty() {
            let fields = body
                .iter()
                .map(|(name, value)| (name.clone(), Value::String(value.clone())));
            content = Value::Object(fields.collect()).to_string().into();
            request = request.header(CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(Full::new(content))
            .expect("the grants file admitted the operation's method, path and header");

        let deadline = Instant::now() + USE_DEADLINE;
        let mut sender = tokio::time::timeout(CONNECT_DEADLINE, self.connect(&operation.target))
            .await
            .map_err(|_| "no connection within the time allowed".to_owned())
            .and_then(|connected| connected)
            .map_err(|error| {
                tracing::warn!(operation = id, %error, "Vault operation target not reached");
                not_sent("its target could not be reached; nothing was sent")
            })?;
        // From here on the request may have reached the target.
        let response = tokio::time::timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| "no answer within the time allowed".to_owned())
            .and_then(|answered| answered.map_err(|error| error.to_string()))
            .map_err(|error| {
                tracing::warn!(operation = id, %error, "Vault operation request failed");
                Status::unknown(format!(
                    "operation `{id}`: the request may have been performed; its outcome is unknown"
                ))
            })?;

        let (head, incoming) = response.into_parts();
        let mut reply = UseResponse {
            status: u32::from(head.status.as_u16()),
            ..Default::default()
        };
        for name in &operation.response_headers {
            let values: Vec<_> = head
                .headers
                .get_all(name.as_str())
                .iter()
                .map(|value| String::from_utf8_lossy(value.as_bytes()))
                .collect();
            if values.is_empty() {
                continue;
            }
            let value = values.join(", ");
            if value.contains(secret) {
                reply.withheld.push(name.clone());
            } else {
                reply.headers.insert(name.to_ascii_lowercase(), value);
            }
        }
        if operation.response_json_fields.is_empty() {
            return Ok(reply);
        }
        let read = body_within(incoming, operation.response_max_bytes);
        let json = match tokio::time::timeout_at(deadline, read).await {
            Ok(Ok(bytes)) => serde_json::from_slice::<Value>(&bytes).ok(),
            Ok(Err(state)) => {
                reply.set_json(state);
                return Ok(reply);
            }
            Err(_) => None,
        };
        let Some(json) = json else {
            reply.set_json(JsonFields::BodyUnreadable);
            return Ok(reply);
        };
        // The secret as JSON text writes it, without the enclosing quotes: a
        // field returns the secret when its JSON text holds this.
        let quoted = Value::String(secret.to_owned()).to_string();
        let written = &quoted[1..quoted.len() - 1];
        for pointer in &operation.response_json_fields {
            let Some(field) = json.pointer(pointer) else {
                continue;
            };
            let text = field.to_string();
            if text.contains(written) {
                reply.withheld.push(pointer.clone());
            } else {
                reply.json_fields.insert(pointer.clone(), text);
            }
        }
        Ok(reply)
    }
}

/// A TLS connector that verifies a server against the platform's trusted root
/// certificates.
async fn platform_tls() -> Result<TlsConnector, String> {
    run_blocking(|| {
        let found = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        let (trusted, _) = roots.add_parsable_certificates(found.certs);
        if trusted == 0 {
            return Err(format!(
                "the platform has no trusted root certificates: {:?}",
                found.errors
            ));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tracing::info!(
            trusted,
            "Vault operations verify https targets against the platform's root certificates"
        );
        Ok(TlsConnector::from(Arc::new(config)))
    })
    .await
    .map_err(|status| status.message().to_owned())?
}

/// The whole body when it is at most `limit` bytes long.
async fn body_within(mut body: Incoming, limit: u64) -> Result<Vec<u8>, JsonFields> {
    let mut read = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| JsonFields::BodyUnreadable)?;
        if let Some(data) = frame.data_ref() {
            read.extend_from_slice(data);
            if read.len() as u64 > limit {
                return Err(JsonFields::BodyTooLarge);
            }
        }
    }
    Ok(read)
}

#[tonic::async_trait]
impl VaultUseService for VaultUse {
    async fn list_operations(
        &self,
        req: Request<ListOperationsRequest>,
    ) -> Result<Response<ListOperationsResponse>, Status> {
        let (agent, grants) = self.caller(&req).await?;
        let operations = grants
            .operations(&agent, Utc::now())
            .into_iter()
            .map(|(operation, expires_at)| proto::Operation {
                id: operation.id.clone(),
                secret_ref: format!("{}/{}", operation.namespace, operation.key),
                method: operation.method.to_string(),
                origin: operation.origin.clone(),
                path: operation.path.clone(),
                body: operation
                    .body
                    .iter()
                    .map(|(name, pattern)| (name.clone(), pattern.as_str().to_owned()))
                    .collect(),
                response_headers: operation.response_headers.clone(),
                response_json_fields: operation.response_json_fields.clone(),
                expires_at: expires_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            })
            .collect();
        Ok(Response::new(ListOperationsResponse { operations }))
    }

    async fn r#use(&self, req: Request<UseRequest>) -> Result<Response<UseResponse>, Status> {
        let (agent, grants) = self.caller(&req).await?;
        let UseRequest {
            operation: id,
            body,
        } = req.into_inner();
        let operation = grants.operation(&agent, &id, Utc::now()).ok_or_else(|| {
            Status::permission_denied(format!("operation `{id}` is not granted to this agent"))
        })?;
        let body: BTreeMap<String, String> = body.into_iter().collect();
        operation
            .admit_body(&body)
            .map_err(Status::invalid_argument)?;
        let secret = self.secret(&operation).await?;
        let reply = self.perform(&operation, &secret, &body).await?;
        tracing::info!(
            agent,
            operation = operation.id,
            status = reply.status,
            "Vault operation performed"
        );
        Ok(Response::new(reply))
    }
}

/// The route of the Vault use service of a user runtime. `vault` is the Vault
/// plugin's [`SECRETS_SERVICE`]; `book` is the owner's grants file, without
/// which nothing is granted.
pub fn build_vault_use_routes(
    auth: Arc<dyn AuthProvider>,
    ready: Arc<DataPlaneReady>,
    foreign_ca_verifier: ForeignCaVerifierSlot,
    scope: RuntimeScope,
    book: Option<Arc<GrantBook>>,
    vault: Arc<dyn GrpcService>,
    max_message_bytes: usize,
) -> axum::Router {
    let server = VaultUseServiceServer::new(VaultUse {
        auth,
        ready,
        foreign_ca_verifier,
        scope: Arc::new(scope),
        book,
        vault,
        tls: OnceCell::new(),
    })
    .max_decoding_message_size(max_message_bytes)
    .max_encoding_message_size(max_message_bytes);
    axum::Router::new().route_service("/nexus.vault.v1.VaultUseService/{*method}", server)
}
