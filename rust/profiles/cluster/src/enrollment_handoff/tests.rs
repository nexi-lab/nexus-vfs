use super::*;
use std::path::Path;

fn verify(ca: &[u8], record: &[u8], destination: &str, path: &Path) -> Result<()> {
    Handoff::new(ca, digest(&SHA256, record).as_ref(), destination)?.verify_file(path)
}
use lib::transport_primitives::authorship::sign;
use nexus_raft::transport::{generate_node_cert, generate_zone_ca};
use ring::digest::{digest, SHA256};

#[test]
fn consent_is_scoped_to_the_issuer_record_and_destination() {
    let (ca, issuer_key) = generate_zone_ca("root").unwrap();
    let (other_ca, _) = generate_zone_ca("other").unwrap();
    let (_, ordinary_key) = generate_node_cert(11, "root", &ca, &issuer_key, &[], None).unwrap();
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
