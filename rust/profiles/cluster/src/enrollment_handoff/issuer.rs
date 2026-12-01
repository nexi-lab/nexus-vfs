use super::Handoff;
use anyhow::{ensure, Context, Result};
use clap::Args;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

/// The local issuer administrator supplies both approved values independently
/// of the destination's public Node certificate on stdin.
#[derive(Args, Debug)]
pub(crate) struct Approval {
    /// SHA-256 of the exact original reservation approved by the administrator.
    #[arg(long)]
    approved_reservation_sha256: String,
    /// Independently confirmed complete Node identity URI.
    #[arg(long)]
    approved_destination: String,
    /// Absolute path in the administrator's controlled export directory.
    #[arg(long)]
    output: PathBuf,
}

impl Approval {
    pub(crate) fn run(&self, data_dir: &Path, certificate: impl Read) -> Result<()> {
        ensure!(
            self.output.is_absolute(),
            "an absolute handoff output is required"
        );
        let parent = self
            .output
            .parent()
            .context("handoff requires an output directory")?;
        let mut digest = [0u8; 32];
        hex::decode_to_slice(&self.approved_reservation_sha256, &mut digest)
            .context("approved reservation must be a 64-digit SHA-256 digest")?;
        let mut leaf = Vec::new();
        certificate.take(16385).read_to_end(&mut leaf)?;
        ensure!(
            leaf.len() <= 16384,
            "destination certificate exceeds 16 KiB"
        );
        let tls = data_dir.join("tls");
        let ca = std::fs::read(tls.join("ca.pem")).context("read local issuer CA")?;
        let destination = nexus_raft::transport::local_node_identity(&leaf, &ca)
            .map_err(anyhow::Error::msg)?
            .identity_uri();
        ensure!(
            destination == self.approved_destination,
            "certified Node differs from the administrator's approved destination"
        );
        let handoff = Handoff::new(&ca, &digest, &destination)?;
        match std::fs::symlink_metadata(&self.output) {
            Ok(_) => handoff.verify_file(&self.output)?,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                self.publish(&handoff, parent, &tls)?;
            }
            Err(error) => return Err(error.into()),
        }
        #[cfg(unix)]
        lib::file_durability::sync_directory(parent)?;
        Ok(())
    }

    fn publish(&self, handoff: &Handoff, parent: &Path, tls: &Path) -> Result<()> {
        let key = std::fs::read(tls.join("ca-key.pem")).context("read local issuer signing key")?;
        let proof = lib::transport_primitives::authorship::sign(&handoff.message, &key)
            .map_err(anyhow::Error::msg)?;
        handoff
            .verify(&proof)
            .context("issuer key differs from the pinned CA")?;
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(&proof)?;
        staged.as_file().sync_all()?;
        match staged.persist_noclobber(&self.output) {
            Ok(_) => {}
            Err(error) if error.error.kind() == ErrorKind::AlreadyExists => {
                handoff.verify_file(&self.output)?;
            }
            Err(error) => return Err(error.error.into()),
        }
        Ok(())
    }
}
