//! An issuer's consent to move one exact enrollment reservation to a Node.
use anyhow::{ensure, Context, Result};
use ring::{digest, signature};
use std::io::Read;
use std::path::Path;
use x509_parser::prelude::{FromDer, X509Certificate};

pub(super) mod issuer;

pub(super) struct Handoff {
    message: Vec<u8>,
    public_key: Vec<u8>,
}

impl Handoff {
    pub(super) fn new(ca_pem: &[u8], reservation_sha256: &[u8], destination: &str) -> Result<Self> {
        ensure!(
            reservation_sha256.len() == 32,
            "expected a SHA-256 reservation digest"
        );
        let der = lib::transport_primitives::first_certificate_der(ca_pem, "enrollment CA")
            .map_err(anyhow::Error::msg)?;
        let (trailing, ca) = X509Certificate::from_der(&der)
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
        message.extend_from_slice(digest::digest(&digest::SHA256, &der).as_ref());
        message.extend_from_slice(reservation_sha256);
        message.extend_from_slice(destination.as_bytes());
        Ok(Self {
            message,
            public_key: ca.public_key().subject_public_key.data.to_vec(),
        })
    }

    fn verify(&self, proof: &[u8]) -> Result<()> {
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &self.public_key)
            .verify(&self.message, proof)
            .map_err(|_| {
                anyhow::anyhow!(
                    "issuer handoff does not authorize this reservation and destination"
                )
            })
    }

    pub(super) fn verify_file(&self, path: &Path) -> Result<()> {
        let metadata = std::fs::symlink_metadata(path).context("read issuer handoff metadata")?;
        ensure!(
            metadata.file_type().is_file(),
            "issuer handoff must be a regular file"
        );
        // A DER signature for two P-256 scalars occupies at most 72 bytes.
        let mut proof = Vec::new();
        std::fs::File::open(path)?
            .take(73)
            .read_to_end(&mut proof)?;
        self.verify(&proof)
    }
}

#[cfg(test)]
mod tests;
