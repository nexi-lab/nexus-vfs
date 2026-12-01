//! Canonical Node identity shared by credential issuance and TLS admission.

use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer, X509Certificate},
};

const PREFIX: &str = "nexus://zone/";

/// Build the Node identity URI carried by its signed certificate.
pub fn node_identity_uri(zone_id: &str, node_id: u64) -> String {
    format!("{PREFIX}{zone_id}/node/{node_id}")
}

/// Parse a Node identity URI. Certificate admission additionally checks its
/// canonical representation and the zone's existing-reference contract.
pub fn parse_node_identity_uri(uri: &str) -> Option<(String, u64)> {
    let (zone, node) = uri.strip_prefix(PREFIX)?.split_once("/node/")?;
    if zone.is_empty() {
        return None;
    }
    Some((zone.to_owned(), node.parse().ok()?))
}

/// Extract exactly one canonical Node identity. The TLS verifier supplies
/// issuer, validity, key usage and proof-of-possession verification.
pub fn node_identity_from_x509(leaf: &X509Certificate<'_>) -> Result<(String, u64), String> {
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| "invalid Node SAN")?
        .ok_or("missing Node SAN")?;
    let mut identities = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) if uri.starts_with("nexus://") => Some(*uri),
            _ => None,
        });
    let identity = identities.next().ok_or("missing Node identity")?;
    if identities.next().is_some() {
        return Err("Node certificate must carry exactly one Nexus identity".into());
    }
    let (zone, node) =
        parse_node_identity_uri(identity).ok_or("certificate does not name a Node")?;
    contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &zone)
        .map_err(|error| error.to_string())?;
    if node_identity_uri(&zone, node) != identity {
        return Err("Node identity is not canonical".into());
    }
    Ok((zone, node))
}

/// Signed identity/time/role information, not proof of key possession. Network
/// callers must supply the actual TLS leaf; a public certificate is not auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalNodeCertificate {
    pub node_id: u64,
    pub zone_id: String,
    pub serial: Vec<u8>,
}

impl LocalNodeCertificate {
    /// The canonical identity URI the certificate's SAN carries. It names the
    /// Node, not one credential: renewal keeps it while serial and key change.
    pub fn identity_uri(&self) -> String {
        node_identity_uri(&self.zone_id, self.node_id)
    }
}

/// Verify against the configured LOCAL cluster anchor, never the union of
/// client-auth anchors or an issuer DN. Foreign-CA registration cannot confer
/// Node authority. This primitive does not add CRL distribution/consensus.
pub fn current_local_node_certificate(
    der: &[u8],
    local_ca_der: &[u8],
) -> Result<LocalNodeCertificate, String> {
    let leaf = current_local_leaf(der, local_ca_der)?;
    let (zone_id, node_id) = node_identity_from_x509(&leaf)?;
    Ok(LocalNodeCertificate {
        node_id,
        zone_id,
        serial: leaf.raw_serial().to_vec(),
    })
}

/// Verify the current Node leaf in a PEM bundle against the supplied local CA
/// and return its unique certified Node identity.
pub fn local_node_identity(cert_pem: &[u8], ca_pem: &[u8]) -> Result<LocalNodeCertificate, String> {
    let leaf = super::first_certificate_der(cert_pem, "Node")?;
    let ca = super::first_certificate_der(ca_pem, "cluster CA")?;
    current_local_node_certificate(&leaf, &ca)
}

/// A current leaf signed by the configured local CA. The caller checks its role.
pub fn current_local_leaf<'a>(
    der: &'a [u8],
    local_ca_der: &[u8],
) -> Result<X509Certificate<'a>, String> {
    let leaf = locally_signed_leaf(der, local_ca_der)?;
    if !leaf.validity().is_valid() {
        return Err("Node certificate is malformed or outside its validity window".into());
    }
    Ok(leaf)
}

/// Check the CA and the leaf signature. Bootstrap callers supply role-specific time checks.
pub fn locally_signed_leaf<'a>(
    der: &'a [u8],
    local_ca_der: &[u8],
) -> Result<X509Certificate<'a>, String> {
    let (rest, leaf) = X509Certificate::from_der(der).map_err(|_| "invalid Node certificate")?;
    if !rest.is_empty() {
        return Err("Node certificate is malformed or outside its validity window".into());
    }
    let (rest, ca) =
        X509Certificate::from_der(local_ca_der).map_err(|_| "invalid local cluster CA")?;
    if !rest.is_empty()
        || !ca.validity().is_valid()
        || !super::authorship::cert_signed_by(&leaf, &ca)
    {
        return Err("Node certificate is not signed by the local cluster CA".into());
    }
    Ok(leaf)
}
