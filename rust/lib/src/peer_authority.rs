//! Syntax shared by stored peer addresses and transport endpoints.

/// A host and non-zero port. IPv6 literals are bracketed in its displayed form.
pub struct PeerAuthority<'a> {
    pub hostname: &'a str,
    pub port: u16,
}

impl<'a> PeerAuthority<'a> {
    /// Parse an operator address, optionally prefixed by an HTTP scheme.
    pub fn parse(input: &'a str) -> Result<Self, String> {
        parse_peer(input, false).map(|(_, authority)| authority)
    }
}

impl std::fmt::Display for PeerAuthority<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let host = self.hostname;
        if host.contains(':') && !host.starts_with('[') && !host.ends_with(']') {
            write!(f, "[{host}]:{}", self.port)
        } else {
            write!(f, "{host}:{}", self.port)
        }
    }
}

pub(crate) fn parse_peer(
    s: &str,
    allow_id_prefix: bool,
) -> Result<(Option<u64>, PeerAuthority<'_>), String> {
    let s = s.trim();
    let addr = s
        .strip_prefix("http://")
        .or_else(|| s.strip_prefix("https://"))
        .unwrap_or(s);

    let (explicit_id, addr) = match addr.find('@') {
        Some(pos) => {
            if !allow_id_prefix {
                let prefix = &addr[..pos];
                let remainder = &addr[pos + 1..];
                return Err(format!(
                    "peer address '{s}' uses the legacy 'id@host:port' form \
                         (id='{prefix}'); pass just 'host:port' (e.g. '{remainder}').  \
                         Peer node_id is opaque + random per boot — the transport \
                         layer learns it from the first inbound raft message via \
                         learn_peer_address; carrying an explicit id in the operator-\
                         facing address book had no protocol purpose."
                ));
            }
            let id_str = &addr[..pos];
            let id = id_str
                .parse::<u64>()
                .map_err(|_| format!("invalid node id in '{}': '{}'", s, id_str))?;
            if id == 0 {
                return Err(format!("node id must be non-zero in '{}'", s));
            }
            (Some(id), &addr[pos + 1..])
        }
        None => (None, addr),
    };

    Ok((explicit_id, parse_host_port(addr, s)?))
}

fn parse_host_port<'a>(addr: &'a str, original: &str) -> Result<PeerAuthority<'a>, String> {
    let (hostname, port_str) = if let Some(rest) = addr.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(format!("missing closing ']' in '{}'", original));
        };
        let hostname = &rest[..close_idx];
        let remainder = &rest[close_idx + 1..];
        let Some(port_str) = remainder.strip_prefix(':') else {
            return Err(format!("expected ':port' after host in '{}'", original));
        };
        (hostname, port_str)
    } else {
        let Some((hostname, port_str)) = addr.rsplit_once(':') else {
            return Err(format!("expected 'host:port', got '{}'", original));
        };

        // Require bracketed IPv6 to avoid ambiguous host/port parsing.
        if hostname.contains(':') {
            return Err(format!("IPv6 addresses must be bracketed: '{}'", original));
        }
        (hostname, port_str)
    };

    let hostname = hostname.trim();
    if hostname.is_empty() {
        return Err(format!("host cannot be empty: '{}'", original));
    }

    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in '{}': '{}'", original, port_str))?;
    if port == 0 {
        return Err(format!("port must be 1-65535 in '{}'", original));
    }

    Ok(PeerAuthority { hostname, port })
}
