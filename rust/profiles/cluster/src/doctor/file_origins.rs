//! Compare recorded external references across all locally available zones.
use super::discover_zones;
use anyhow::{ensure, Context, Result};
use nexus_raft::raft::{inspect_file_origins, ExternalFileHead, LocalReadPoint, ZonePersistence};
use serde::Serialize;
use std::{collections::BTreeMap, io::Write, path::Path};

#[derive(Serialize)]
struct Replica {
    #[serde(flatten)]
    point: LocalReadPoint,
    file_publication: Option<uuid::Uuid>,
    external_file_heads: usize,
}

#[derive(Serialize)]
struct Claim {
    zone: String,
    #[serde(flatten)]
    head: ExternalFileHead,
}

#[derive(Serialize)]
struct Report {
    interpretation: &'static str,
    replicas: Vec<Replica>,
    shared_external_references: BTreeMap<String, Vec<Claim>>,
    missing_external_references: Vec<Claim>,
}

pub(crate) fn file_origins(data_dir: &Path) -> Result<()> {
    let zones = discover_zones(data_dir, None)?;
    ensure!(
        !zones.is_empty(),
        "no local replicas found under {}",
        data_dir.display()
    );
    let mut references = BTreeMap::<String, Vec<Claim>>::new();
    let mut missing = Vec::new();
    let mut replicas = Vec::new();
    for (zone, _) in zones {
        let replica = ZonePersistence::open(data_dir, &zone)?;
        let mut count = 0;
        let (point, publication) = inspect_file_origins(&replica, |reference, head| {
            count += 1;
            let claim = Claim {
                zone: zone.clone(),
                head,
            };
            if reference.is_empty() {
                missing.push(claim);
            } else {
                references.entry(reference).or_default().push(claim);
            }
        })
        .with_context(|| format!("inspect file origins for '{zone}'"))?;
        replicas.push(Replica {
            point,
            file_publication: publication,
            external_file_heads: count,
        });
    }
    references.retain(|_, claims| {
        claims
            .iter()
            .skip(1)
            .any(|claim| claim.zone != claims[0].zone)
    });
    let report = Report {
        interpretation: "Exact reference matches across locally applied zone images. Different backends can use the same reference. Verify the original backend and bytes independently before recovery; absent matches cannot establish ownership.",
        replicas,
        shared_external_references: references,
        missing_external_references: missing,
    };
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, &report)?;
    writeln!(out)?;
    Ok(())
}
