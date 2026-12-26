//! The owner's grants for the Vault of a confined runtime: which agent may
//! have the runtime perform which HTTP operation with which secret, and until
//! when.
//!
//! The grants file is the owner's statement and the one place an operation is
//! defined. [`GrantBook`] reads it again for every use, so a grant removed from
//! the file refuses the next call. While the file cannot be read or is not
//! valid, nothing is granted.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use http::uri::PathAndQuery;
use http::{Method, Uri};
use parking_lot::Mutex;
use regex::Regex;
use serde::Deserialize;

const VERSION: u64 = 1;
const HTTP_METHODS: [Method; 5] = [
    Method::GET,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
];
const RESERVED_HEADERS: [&str; 4] = ["host", "content-length", "transfer-encoding", "connection"];
const CREDENTIAL_RESPONSE_HEADERS: [&str; 4] = [
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "cookie",
];
/// The most one use reads of a response, and the limit of an operation that
/// declares no smaller one.
const MAX_RESPONSE_BYTES: u64 = 65_536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawGrants {
    version: u64,
    owner: String,
    operations: Vec<RawOperation>,
    grants: Vec<RawGrant>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum RawOperation {
    Http(RawHttp),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttp {
    id: String,
    #[serde(rename = "ref")]
    secret_ref: String,
    method: String,
    origin: String,
    path: String,
    header: String,
    scheme: Option<String>,
    redirect: String,
    body: Option<BTreeMap<String, String>>,
    response: RawResponse,
}

/// What an operation returns: named headers and JSON fields, never a body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawResponse {
    headers: Vec<String>,
    json_fields: Vec<String>,
    max_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawGrant {
    agent: String,
    operation: String,
    expires_at: String,
}

/// One HTTP request the runtime performs with one secret.
#[derive(Debug)]
pub struct Operation {
    pub id: String,
    pub namespace: String,
    pub key: String,
    pub method: Method,
    /// `scheme://host[:port]`: https, or http to a loopback host.
    pub origin: String,
    pub path: String,
    /// Where the request connects: the host and port of `origin`.
    pub target: Target,
    /// `path`, as the request line carries it.
    pub request_target: Uri,
    /// The request header that carries the secret, after `scheme` and a space
    /// when a scheme is declared.
    pub header: String,
    pub scheme: Option<String>,
    /// The JSON body fields a use supplies, each with the pattern its whole
    /// value must match.
    pub body: BTreeMap<String, Pattern>,
    pub response_headers: Vec<String>,
    /// RFC 6901 pointers into the response's JSON.
    pub response_json_fields: Vec<String>,
    pub response_max_bytes: u64,
}

/// The server an operation's request is sent to.
#[derive(Debug)]
pub struct Target {
    pub is_tls: bool,
    /// A DNS name or an IP address.
    pub host: String,
    pub port: u16,
    /// `host[:port]` as the origin writes it: the request's `Host`.
    pub authority: String,
}

/// A pattern the whole of a value must match.
#[derive(Debug)]
pub struct Pattern {
    written: String,
    whole: Regex,
}

impl Pattern {
    /// The pattern as the grants file writes it.
    pub fn as_str(&self) -> &str {
        &self.written
    }
}

impl Operation {
    /// Admit the body fields of one use: exactly the declared fields, each
    /// matching its pattern.
    pub fn admit_body(&self, given: &BTreeMap<String, String>) -> Result<(), String> {
        let id = &self.id;
        if let Some(name) = given.keys().find(|name| !self.body.contains_key(*name)) {
            return Err(format!("operation `{id}` declares no body `{name}`"));
        }
        for (name, pattern) in &self.body {
            let Some(value) = given.get(name) else {
                return Err(format!("operation `{id}` requires body `{name}`"));
            };
            if !pattern.whole.is_match(value) {
                return Err(format!(
                    "operation `{id}` body `{name}` does not match its declared pattern"
                ));
            }
        }
        Ok(())
    }
}

struct Grant {
    agent: String,
    operation: Arc<Operation>,
    expires_at: DateTime<Utc>,
}

/// A validated grants file.
pub struct Grants {
    grants: Vec<Grant>,
}

impl Grants {
    /// Parse and validate the bytes of the grants file of `owner`'s runtime.
    /// The message of a refusal names the operation or grant at fault.
    pub fn parse(bytes: &[u8], owner: &str) -> Result<Self, String> {
        let raw: RawGrants = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        if raw.version != VERSION {
            return Err(format!("version must be {VERSION}"));
        }
        if raw.owner != owner {
            return Err(format!(
                "the file is for owner `{}`, this runtime belongs to `{owner}`",
                raw.owner
            ));
        }
        let mut operations = BTreeMap::new();
        for RawOperation::Http(http) in &raw.operations {
            let operation =
                operation(http).map_err(|error| format!("operation `{}`: {error}", http.id))?;
            if operations
                .insert(operation.id.clone(), Arc::new(operation))
                .is_some()
            {
                return Err(format!("operation id `{}` is not unique", http.id));
            }
        }
        let mut seen = BTreeSet::new();
        let mut grants = Vec::with_capacity(raw.grants.len());
        for grant in raw.grants {
            let RawGrant {
                agent,
                operation: id,
                expires_at,
            } = grant;
            let at_fault = |error: String| format!("grant of `{id}` to `{agent}`: {error}");
            if agent.is_empty() || agent.len() > 256 || agent.chars().any(char::is_control) {
                return Err(at_fault("agent is not a valid identity".into()));
            }
            if agent == owner {
                return Err(at_fault("a grant names an agent, not the owner".into()));
            }
            let Some(operation) = operations.get(&id) else {
                return Err(at_fault("no such operation is defined".into()));
            };
            let expires_at = DateTime::parse_from_rfc3339(&expires_at)
                .map_err(|_| at_fault("expiresAt must be an RFC 3339 timestamp".into()))?
                .with_timezone(&Utc);
            if !seen.insert((agent.clone(), id.clone())) {
                return Err(at_fault("the grant is repeated".into()));
            }
            grants.push(Grant {
                agent,
                operation: Arc::clone(operation),
                expires_at,
            });
        }
        Ok(Self { grants })
    }

    /// The operations `agent` holds a grant for that has not expired at `now`,
    /// each with the time its grant expires.
    pub fn operations(
        &self,
        agent: &str,
        now: DateTime<Utc>,
    ) -> Vec<(Arc<Operation>, DateTime<Utc>)> {
        self.grants
            .iter()
            .filter(|grant| grant.agent == agent && now < grant.expires_at)
            .map(|grant| (Arc::clone(&grant.operation), grant.expires_at))
            .collect()
    }

    /// The operation `id`, when `agent` holds a grant for it that has not
    /// expired at `now`.
    pub fn operation(&self, agent: &str, id: &str, now: DateTime<Utc>) -> Option<Arc<Operation>> {
        self.grants
            .iter()
            .find(|grant| grant.agent == agent && grant.operation.id == id)
            .filter(|grant| now < grant.expires_at)
            .map(|grant| Arc::clone(&grant.operation))
    }
}

fn operation(raw: &RawHttp) -> Result<Operation, String> {
    let id = &raw.id;
    let mut characters = id.chars();
    if id.len() > 64
        || !characters
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        || !characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err("id must match ^[a-z0-9][a-z0-9_-]{0,63}$".into());
    }
    let (namespace, key) = raw
        .secret_ref
        .split_once('/')
        .filter(|(namespace, key)| !namespace.is_empty() && !key.is_empty() && !key.contains('/'))
        .ok_or("ref must be exactly `namespace/key`")?;
    let target = origin(&raw.origin)?;
    let method = HTTP_METHODS
        .into_iter()
        .find(|method| method.as_str() == raw.method)
        .ok_or("method must be one of GET, POST, PUT, PATCH, DELETE")?;
    if !raw.path.starts_with('/') || raw.path.contains("..") || raw.path.contains(['?', '#']) {
        return Err("path must start with `/` and contain no `..`, `?` or `#`".into());
    }
    // The path is sent as it is written, so it is written as HTTP sends it.
    let request_target = Some(raw.path.as_str())
        .filter(|path| path.bytes().all(|byte| byte.is_ascii_graphic()))
        .and_then(|path| path.parse::<PathAndQuery>().ok())
        .map(Uri::from)
        .ok_or(
            "path must be one an HTTP request line can carry; percent-encode other characters",
        )?;
    if !is_token(&raw.header)
        || RESERVED_HEADERS.contains(&raw.header.to_ascii_lowercase().as_str())
    {
        return Err(
            "header must be an HTTP token other than Host, Content-Length, Transfer-Encoding \
             or Connection"
                .into(),
        );
    }
    if raw
        .scheme
        .as_deref()
        .is_some_and(|scheme| !is_token(scheme))
    {
        return Err("scheme must be an HTTP token".into());
    }
    if raw.redirect != "deny" {
        return Err("redirect must be \"deny\"".into());
    }
    if let Some(header) = raw.response.headers.iter().find(|header| {
        !is_token(header)
            || CREDENTIAL_RESPONSE_HEADERS.contains(&header.to_ascii_lowercase().as_str())
    }) {
        return Err(format!(
            "response.headers `{header}` must be an HTTP token other than Set-Cookie, \
             Authorization, Proxy-Authorization or Cookie"
        ));
    }
    if let Some(field) = raw
        .response
        .json_fields
        .iter()
        .find(|field| !is_json_pointer(field))
    {
        return Err(format!(
            "response.jsonFields `{field}` must be a JSON Pointer (RFC 6901) starting with `/`"
        ));
    }
    let response_max_bytes = raw.response.max_bytes.unwrap_or(MAX_RESPONSE_BYTES);
    if !(1..=MAX_RESPONSE_BYTES).contains(&response_max_bytes) {
        return Err(format!(
            "response.maxBytes must be an integer from 1 to {MAX_RESPONSE_BYTES}"
        ));
    }
    let body = raw
        .body
        .iter()
        .flatten()
        .map(|(name, pattern)| {
            anchored(pattern)
                .map(|pattern| (name.clone(), pattern))
                .map_err(|error| format!("body `{name}`: {error}"))
        })
        .collect::<Result<_, _>>()?;
    Ok(Operation {
        id: id.clone(),
        namespace: namespace.to_owned(),
        key: key.to_owned(),
        method,
        origin: raw.origin.clone(),
        path: raw.path.clone(),
        target,
        request_target,
        header: raw.header.clone(),
        scheme: raw.scheme.clone(),
        body,
        response_headers: raw.response.headers.clone(),
        response_json_fields: raw.response.json_fields.clone(),
        response_max_bytes,
    })
}

/// Scheme, host and optional port only: https, or http to a loopback host.
fn origin(raw: &str) -> Result<Target, String> {
    let target = raw.parse::<Uri>().ok().and_then(|uri| {
        let host = uri.host().filter(|host| !host.is_empty())?;
        let is_tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") if is_loopback(host) => false,
            _ => return None,
        };
        let port = uri.port_u16();
        // The authority as this reading of it writes it. The text may hold
        // nothing else there (user information, a port that is not a number),
        // and nothing the parser drops (a fragment).
        let authority = port.map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
        let is_bare = uri
            .authority()
            .is_some_and(|written| written.as_str() == authority)
            && uri.path() == "/"
            && !raw.ends_with('/')
            && uri.query().is_none()
            && !raw.contains('#');
        is_bare.then(|| Target {
            is_tls,
            host: host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            port: port.unwrap_or(if is_tls { 443 } else { 80 }),
            authority,
        })
    });
    target.ok_or_else(|| {
        "origin must be scheme://host[:port] using https, or http only to a loopback host".into()
    })
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// An RFC 7230 `token`.
fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// An RFC 6901 pointer below the root: `/`-separated tokens in which `~` only
/// begins the escapes `~0` and `~1`.
fn is_json_pointer(pointer: &str) -> bool {
    pointer.starts_with('/')
        && pointer
            .split('~')
            .skip(1)
            .all(|escaped| escaped.starts_with(['0', '1']))
}

/// A pattern written as `^...$`, compiled to match a whole value even when it
/// alternates between its anchors.
fn anchored(pattern: &str) -> Result<Pattern, String> {
    if !pattern.starts_with('^') || !pattern.ends_with('$') {
        return Err("pattern must start with `^` and end with `$`".into());
    }
    Regex::new(pattern)
        .and_then(|_| Regex::new(&format!("^(?:{pattern})$")))
        .map(|whole| Pattern {
            written: pattern.to_owned(),
            whole,
        })
        .map_err(|error| format!("pattern does not compile: {error}"))
}

/// The grants file of one runtime.
pub struct GrantBook {
    path: PathBuf,
    owner: String,
    last: Mutex<Last>,
}

/// The bytes last read from the file and the grants they hold.
struct Last {
    bytes: Option<Vec<u8>>,
    grants: Option<Arc<Grants>>,
}

impl GrantBook {
    /// Open the grants file of `owner`'s runtime. A file that cannot be read
    /// or is not valid is refused, with a message that names what is at fault.
    pub fn open(path: PathBuf, owner: &str) -> Result<Self, String> {
        let bytes =
            std::fs::read(&path).map_err(|error| format!("read {}: {error}", path.display()))?;
        let grants =
            Grants::parse(&bytes, owner).map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(Self {
            path,
            owner: owner.to_owned(),
            last: Mutex::new(Last {
                bytes: Some(bytes),
                grants: Some(Arc::new(grants)),
            }),
        })
    }

    /// The grants in force now, or `None` while the file cannot be read or is
    /// not valid. The file is read on every call and parsed again only when
    /// its bytes changed; each change is logged once.
    pub fn current(&self) -> Option<Arc<Grants>> {
        let read = std::fs::read(&self.path);
        let mut last = self.last.lock();
        match read {
            Ok(bytes) if last.bytes.as_ref() == Some(&bytes) => {}
            Ok(bytes) => {
                last.grants = match Grants::parse(&bytes, &self.owner) {
                    Ok(grants) => {
                        tracing::info!(path = %self.path.display(), "Vault grants read again");
                        Some(Arc::new(grants))
                    }
                    Err(error) => {
                        tracing::warn!(
                            path = %self.path.display(),
                            %error,
                            "Vault grants file is not valid; nothing is granted"
                        );
                        None
                    }
                };
                last.bytes = Some(bytes);
            }
            Err(error) => {
                if last.bytes.is_some() {
                    tracing::warn!(
                        path = %self.path.display(),
                        %error,
                        "Vault grants file cannot be read; nothing is granted"
                    );
                }
                *last = Last {
                    bytes: None,
                    grants: None,
                };
            }
        }
        last.grants.clone()
    }
}
