use crate::raft::{
    file_versions::{imported_attributes, ImportManifest, ImportPage, Operation, PAGE},
    Command, CommandResult,
};
use crate::transport::proto::nexus::core::FileMetadata;
use crate::zone_manager::ZoneManager;
use prost::Message;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, sync::Arc, time::Duration};

#[derive(Deserialize)]
struct Entry {
    zone: String,
    key: String,
    id: String,
    gen: u64,
    size: usize,
    sha256: String,
    source_root: [u8; 32],
    created_at_ms: Option<i64>,
    modified_at_ms: Option<i64>,
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn run(manager: &ZoneManager, root: &Path, phase: &str) -> Result<Value> {
    let entries: Vec<Entry> = serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
    let rt = manager.runtime_handle();
    let mut notes = vec![];
    if phase == "inspect-manifest" {
        use crate::raft::{file_versions::ManifestInspection, StateMachine};
        let node = manager
            .get_zone("alpha")
            .ok_or("zone missing")?
            .consensus_node();
        let (index, view) =
            rt.block_on(node.read_linearizable(|sm| (sm.last_applied_index(), sm.file_view())))?;
        let result = match view?.inspect_manifest()? {
            ManifestInspection::Complete(hash) => json!({"digest":hash}),
            ManifestInspection::Incomplete(reason) => json!({"incomplete":reason}),
        };
        return Ok(json!({"index":index,"manifest":result}));
    }
    if matches!(
        phase,
        "local-view" | "barrier-view" | "ec-delete" | "ec-register"
    ) {
        use crate::raft::StateMachine;
        use crate::zone_handle::Consistency;
        let zone = manager.get_zone("alpha").ok_or("zone missing")?;
        if phase == "ec-delete" {
            return Ok(json!({"token":zone.delete_metadata("/agents/document", Consistency::Ec)?}));
        }
        if phase == "ec-register" {
            return Ok(
                json!({"token":zone.set_metadata("worker/presence", b"available".to_vec(), Consistency::Ec)?}),
            );
        }
        let node = zone.consensus_node();
        let read = |sm: &crate::raft::FullStateMachine| -> crate::raft::Result<Value> {
            Ok(
                json!({"applied":sm.last_applied_index(), "selected":sm.raft_publication_active()?,
                "enabled":sm.file_format_enabled()?, "hasOriginal":sm.get_metadata("/agents/document")?.is_some(),
                "hasRegister":sm.get_metadata("worker/presence")?.is_some()}),
            )
        };
        return if phase == "barrier-view" {
            Ok(rt.block_on(node.read_linearizable(read))??)
        } else {
            Ok(rt.block_on(node.with_state_machine(read))?)
        };
    }
    if phase == "format-status" {
        use crate::raft::StateMachine;
        let node = manager
            .get_zone("alpha")
            .ok_or("zone missing")?
            .consensus_node();
        let enabled = rt.block_on(node.read_linearizable(|sm| sm.file_format_enabled()))??;
        return Ok(
            json!({"enabled": enabled, "lastLog": node.last_index(), "applied": node.applied_index()}),
        );
    }
    if phase == "enable-format" {
        let node = manager
            .get_zone("alpha")
            .ok_or("zone missing")?
            .consensus_node();
        return Ok(json!(format!(
            "{:?}",
            rt.block_on(node.enable_file_format())?
        )));
    }
    if phase == "activate" {
        let node = manager
            .get_zone("alpha")
            .ok_or("zone missing")?
            .consensus_node();
        let mut manifest = ImportManifest::default();
        let mut ordered: Vec<_> = entries.iter().enumerate().collect();
        ordered.sort_by(|(_, a), (_, b)| a.key.cmp(&b.key));
        for (i, e) in ordered {
            if e.zone != "alpha" {
                continue;
            }
            let raw = fs::read(root.join("raw").join(i.to_string()))?;
            let attributes = imported_attributes(&raw, e.created_at_ms, e.modified_at_ms)?;
            manifest.add(e.key.as_bytes(), &attributes, &e.source_root);
        }
        let out = rt.block_on(node.propose(Command::FileVersion(
            Operation::ActivatePublication(manifest.digest()),
        )))?;
        if !matches!(out, CommandResult::Success) {
            return Err(format!("activation outcome {out:?}").into());
        }
        return Ok(json!(["committed", "alpha"]));
    }
    for (i, e) in entries.iter().enumerate() {
        let node = manager
            .get_zone(&e.zone)
            .ok_or("selected zone is missing")?
            .consensus_node();
        let raw_path = root.join("raw").join(i.to_string());
        if phase == "seed-fresh" {
            let raw = fs::read(&raw_path)?;
            let metadata = FileMetadata::decode(raw.as_slice())?;
            if metadata.path != e.key
                || metadata.content_id != e.id
                || metadata.gen != e.gen
                || metadata.size != e.size as i64
            {
                return Err("source row differs from the selected import".into());
            }
            let eligible =
                rt.block_on(node.read_linearizable(|sm| -> crate::raft::Result<bool> {
                    use crate::raft::StateMachine;
                    Ok(sm.file_format_enabled()?
                        && !sm.raft_publication_active()?
                        && sm.get_metadata(&e.key)?.is_none())
                }))??;
            if !eligible {
                return Err("fixture target must be a new, format-enabled private volume".into());
            }
            let outcome = rt.block_on(node.propose(Command::SetMetadata {
                key: e.key.clone(),
                value: raw,
            }))?;
            if !matches!(outcome, CommandResult::Success) {
                return Err(format!("canonical source row refused {outcome:?}").into());
            }
            notes.push(json!([e.key, "replicated"]));
            continue;
        }
        if phase == "capture" {
            let raw = rt
                .block_on(node.read_linearizable(|sm| sm.get_metadata(&e.key)))??
                .ok_or("missing source row")?;
            let meta = FileMetadata::decode(raw.as_slice())?;
            if meta.content_id != e.id
                || meta.gen != e.gen
                || meta.size != e.size as i64
                || meta.path != e.key
            {
                return Err("source metadata differs".into());
            }
            fs::write(raw_path, &raw)?;
            notes.push(json!([e.key, "captured"]));
            continue;
        }
        let raw = fs::read(raw_path)?;
        let data = fs::read(root.join("bodies").join(i.to_string()))?;
        let proofs = fs::read(root.join("page-proofs").join(i.to_string()))?;
        let hash: String = Sha256::digest(&data)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if hash != e.sha256 || data.len() != e.size {
            return Err("invalid backup".into());
        }
        let n = data.len().div_ceil(PAGE).max(1);
        for p in 0..n {
            let selected = match phase {
                "prefix" => {
                    e.key == "/ledger" || (p == 0 && (e.key == "/long" || e.key == "/race"))
                }
                "finish" => e.key != "/race",
                "publish-all" => true,
                "stale" => e.key == "/race" && p == 1,
                _ => return Err("unknown phase".into()),
            };
            if !selected {
                continue;
            }
            let offset = p * PAGE;
            let op = ImportPage {
                key: e.key.clone(),
                attributes: raw.clone(),
                created_at_ms: e.created_at_ms,
                modified_at_ms: e.modified_at_ms,
                source_root: e.source_root,
                next_page_hash: proofs[p * 32..(p + 1) * 32].try_into()?,
                offset: offset as u64,
                bytes: data[offset..(offset + PAGE).min(data.len())].to_vec(),
            };
            let result =
                rt.block_on(node.propose(Command::FileVersion(Operation::ImportPage(op))))?;
            match (phase, result) {
                ("stale", CommandResult::Error(reason)) if reason == "source metadata changed" => {
                    notes.push(json!([e.key, p, reason]))
                }
                ("stale", _) => return Err("late source page was not refused".into()),
                (_, CommandResult::Success) => notes.push(json!([e.key, p, "committed"])),
                (_, other) => return Err(format!("unexpected page outcome {other:?}").into()),
            }
        }
    }
    Ok(json!(notes))
}

pub fn start(manager: Arc<ZoneManager>) {
    let Some(root) = std::env::var_os("G4_EXISTING_IMPORT_DIR").map(std::path::PathBuf::from)
    else {
        return;
    };
    let label = std::env::var("G4_EXISTING_NODE").unwrap();
    assert!(root.join("disposable-existing-voters").is_file());
    std::thread::spawn(move || {
        let command = root.join(format!("{label}.request"));
        loop {
            if let Ok(request) = fs::read_to_string(&command) {
                let (seq, phase) = request.trim().split_once(' ').unwrap();
                let dest = root.join(format!("{label}-{seq}.json"));
                if !dest.exists() {
                    let result = match run(&manager, &root, phase) {
                        Ok(value) => json!({"ok":value}),
                        Err(err) => json!({"error":err.to_string()}),
                    };
                    let tmp = dest.with_extension("tmp");
                    fs::write(&tmp, result.to_string()).unwrap();
                    fs::rename(tmp, dest).unwrap();
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    });
}

pub(crate) fn pause_attribute_race(
    path: &str,
    phase: &str,
) -> std::result::Result<(), kernel::meta_store::MetaStoreError> {
    use kernel::meta_store::MetaStoreError;
    if !path.ends_with("/attr-race") {
        return Ok(());
    }
    let Some(dir) = std::env::var_os("G4_EXISTING_IMPORT_DIR").map(std::path::PathBuf::from) else {
        return Ok(());
    };
    let hold = dir.join(format!("hold-{phase}"));
    if !dir.join("disposable-existing-voters").is_file() || !hold.is_file() {
        return Ok(());
    }
    std::fs::write(dir.join(format!("paused-{phase}")), b"")
        .map_err(|e| MetaStoreError::IOError(e.to_string()))?;
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while hold.exists() {
        if std::time::Instant::now() > until {
            return Err(MetaStoreError::IOError("fixture pause expired".into()));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}
