use super::read_record;
use anyhow::{ensure, Context, Result};
use std::path::Path;

/// The issuer can endorse one exact saved operation for a validated destination.
pub(super) fn verify(ca_pem: &[u8], record: &[u8], destination: &str, file: &Path) -> Result<()> {
    use ring::{digest, signature};
    use x509_parser::prelude::{FromDer, X509Certificate};

    let proof = read_record(file).context("issuer handoff required for another Node identity")?;
    let der = pem::parse(ca_pem)?;
    let (trailing, ca) = X509Certificate::from_der(der.contents())
        .map_err(|_| anyhow::anyhow!("invalid pinned enrollment CA"))?;
    ensure!(
        trailing.is_empty()
            && ca.is_ca()
            && ca.validity().is_valid()
            && ca
                .key_usage()?
                .is_some_and(|usage| usage.value.digital_signature()),
        "enrollment CA does not authorize this signature"
    );
    let mut message = b"nexus/operator-enrollment/handoff/v1\0".to_vec();
    message.extend_from_slice(digest::digest(&digest::SHA256, der.contents()).as_ref());
    message.extend_from_slice(digest::digest(&digest::SHA256, record).as_ref());
    message.extend_from_slice(destination.as_bytes());
    signature::UnparsedPublicKey::new(
        &signature::ECDSA_P256_SHA256_ASN1,
        ca.public_key().subject_public_key.data.as_ref(),
    )
    .verify(&message, &proof)
    .map_err(|_| {
        anyhow::anyhow!("issuer handoff does not authorize this reservation and destination")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use lib::transport_primitives::authorship::sign;
    use nexus_raft::transport::{generate_node_cert, generate_zone_ca};
    use ring::digest::{digest, SHA256};

    #[test]
    fn consent_is_scoped_to_the_issuer_record_and_destination() {
        let (ca, issuer_key) = generate_zone_ca("root").unwrap();
        let (other_ca, _) = generate_zone_ca("other").unwrap();
        let (_, ordinary_key) =
            generate_node_cert(11, "root", &ca, &issuer_key, &[], None).unwrap();
        let destination = "nexus://zone/root/node/11";
        let original = br#"{"claim":{"actor":"a"},"ownerNodeIdentity":"nexus://zone/root/node/7"}"#;
        let mut message = b"nexus/operator-enrollment/handoff/v1\0".to_vec();
        message.extend_from_slice(digest(&SHA256, pem::parse(&ca).unwrap().contents()).as_ref());
        message.extend_from_slice(digest(&SHA256, original).as_ref());
        message.extend_from_slice(destination.as_bytes());
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("decision");
        assert!(verify(&ca, original, destination, &file).is_err());
        std::fs::write(&file, sign(&message, &ordinary_key).unwrap()).unwrap();
        assert!(verify(&ca, original, destination, &file).is_err());
        std::fs::write(&file, sign(&message, &issuer_key).unwrap()).unwrap();
        verify(&ca, original, destination, &file).unwrap();
        assert!(verify(&other_ca, original, destination, &file).is_err());
        assert!(verify(&ca, b"other reservation", destination, &file).is_err());
        assert!(verify(&ca, original, "nexus://zone/root/node/12", &file).is_err());
    }
}
