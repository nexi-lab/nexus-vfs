//! `nexusd-cluster doctor`: a read-only health audit of a stopped daemon's
//! data directory, aligned by construction with the checks daemon boot runs.

pub(super) use crate::mount_recovery::verify_mount_backup;

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use x509_parser::prelude::{FromDer, X509Certificate};

/// A Node certificate this close to expiry is reported before it can fail a
/// boot; renewal (`enroll`) is an operator action.
const CERTIFICATE_EXPIRY_WARNING_DAYS: i64 = 14;

/// One-shot health audit of a stopped daemon's data directory. Prints a
/// single-screen summary with alarms that name the historical operator
/// failure modes, and exits 2 when any alarm fires (for CI and watch loops).
///
/// The Node certificate section reads `tls/node.pem` through the same
/// identity check boot applies and compares the Node it names with the
/// persisted `.node_id`:
///
///   * `NODE_ID_MISMATCH` / `NODE_ID_MISSING` — the certificate names another
///     Node than the persisted one, or none is persisted; boot refuses.
///   * `CERT_NOT_YET_VALID` / `CERT_EXPIRED` — outside its validity window.
///   * `CERT_UNTRUSTED` — not a current Node leaf of the bundled cluster CA.
///   * `CERT_EXPIRING` (warning) — expires within
///     [`CERTIFICATE_EXPIRY_WARNING_DAYS`], so the daemon's own renewal (due
///     once a third of the lifetime remains) has not succeeded.
///
/// Each zone section reads the persisted ConfState + HardState +
/// last_log_index directly from redb (no driver, no async runtime, no kernel
/// attachment):
///
///   * `STALE_LOG` — log_last_index = 0 but ConfState non-empty.
///     The half-installed state that wedged the Mac↔Win L1 smoke
///     for 8 h.  Use the same `check_zone_resumable_from_indices`
///     invariant `bootstrap_or_join_zone` Branch 1 uses, so doctor
///     and daemon-boot stay aligned by construction.
///
/// `--data-dir` is the same path passed to `nexusd-cluster
/// --data-dir`. The audit includes known replicas whose Raft database is missing.
/// Stop the daemon before auditing its databases so doctor can acquire the redb lock.
/// Replication health is not on disk; [`run_live`] asks the running daemon.
pub(super) fn run(data_dir: &Path, zone_filter: Option<&str>) -> Result<()> {
    if !data_dir.exists() {
        return Err(anyhow::anyhow!(
            "doctor: --data-dir {} does not exist",
            data_dir.display()
        ));
    }
    let zones = discover_zones(data_dir, zone_filter)?;
    let total = zones.len();
    println!("# Doctor — {} zone(s) under {}", total, data_dir.display());
    println!();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    let certificate_alarms = audit_node_certificate(data_dir, now, &mut std::io::stdout().lock())?;
    let zone_alarms = audit_zones(data_dir, zone_filter, zones)?;
    println!(
        "Summary: {certificate_alarms} node-certificate alarm(s); \
         {zone_alarms} alarmed / {total} total zone(s).  {}",
        if certificate_alarms + zone_alarms == 0 {
            "All checks look healthy."
        } else {
            "See the RECOVERY hints above."
        }
    );
    if certificate_alarms + zone_alarms > 0 {
        // Non-zero exit for scripted use (CI alarms, watch loops).
        std::process::exit(2);
    }
    Ok(())
}

/// Audit the Node certificate against the persisted Node ID. The verdict is the
/// boot check itself ([`nexus_raft::transport::local_node_identity`]); the
/// validity window and CA facts around it explain a refusal, judged at `now`
/// (Unix seconds). Returns the number of alarms written.
fn audit_node_certificate(data_dir: &Path, now: i64, out: &mut impl Write) -> Result<usize> {
    let tls_dir = nexus_raft::node_storage::host_directory(data_dir)?.join("tls");
    let (cert_path, ca_path) = (tls_dir.join("node.pem"), tls_dir.join("ca.pem"));
    writeln!(out, "## node certificate")?;
    let Some(cert_pem) = read_optional(&cert_path)? else {
        writeln!(
            out,
            "  none at {} (a --no-tls node, or one not yet enrolled)\n",
            cert_path.display()
        )?;
        return Ok(0);
    };
    writeln!(out, "  certificate = {}", cert_path.display())?;
    let mut findings = Findings::default();
    let leaf_der = lib::transport_primitives::first_certificate_der(&cert_pem, "Node").ok();
    let Some((_, leaf)) = leaf_der
        .as_deref()
        .and_then(|der| X509Certificate::from_der(der).ok())
    else {
        findings.alarms.push(format!(
            "CERT_UNTRUSTED: {} holds no X.509 certificate",
            cert_path.display()
        ));
        return findings.write(out, data_dir);
    };

    // The subject CN is display only (a hostname or the Node ID); the Node is
    // the identity URI SAN the transport authenticates peers by.
    writeln!(out, "  subject     = {}", leaf.subject())?;
    let named = lib::transport_primitives::node_identity_from_x509(&leaf);
    match &named {
        Ok((zone, node)) => writeln!(
            out,
            "  names       = {}",
            lib::transport_primitives::node_identity_uri(zone, *node)
        )?,
        Err(error) => writeln!(out, "  names       = no Node identity ({error})")?,
    }
    let persisted = nexus_raft::distributed_coordinator::read_node_id(data_dir);
    match &persisted {
        Ok(Some(node)) => writeln!(out, "  node_id     = {node}")?,
        Ok(None) => writeln!(out, "  node_id     = none persisted")?,
        Err(error) => writeln!(out, "  node_id     = unreadable ({error})")?,
    }

    let validity = leaf.validity();
    let (start, end) = (
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    );
    writeln!(
        out,
        "  validity    = {} .. {}",
        validity.not_before, validity.not_after
    )?;
    if now < start {
        findings.clock_skew = true;
        findings.alarms.push(format!(
            "CERT_NOT_YET_VALID: valid only from {}, {}s ahead of this host's clock",
            validity.not_before,
            start - now
        ));
    } else if now > end {
        findings
            .alarms
            .push(format!("CERT_EXPIRED: expired {}", validity.not_after));
    } else if end - now < CERTIFICATE_EXPIRY_WARNING_DAYS * 86_400 {
        findings.warnings.push(format!(
            "CERT_EXPIRING: expires in {} day(s)",
            (end - now) / 86_400
        ));
    }

    match read_optional(&ca_path)? {
        None => findings.alarms.push(format!(
            "CERT_UNTRUSTED: no cluster CA at {}",
            ca_path.display()
        )),
        Some(ca_pem) => {
            let verdict = nexus_raft::transport::local_node_identity(&cert_pem, &ca_pem);
            if !write_authority(out, &leaf, &ca_pem)? {
                findings.alarms.push(format!(
                    "CERT_UNTRUSTED: the CA at {} does not sign this certificate",
                    ca_path.display()
                ));
            } else if let (Err(error), true) = (verdict, findings.alarms.is_empty()) {
                // The boot check; a validity alarm above already explains its refusal.
                findings.alarms.push(format!("CERT_UNTRUSTED: {error}"));
            }
        }
    }

    match (named, persisted) {
        (Ok((_, named)), Ok(Some(persisted))) if named != persisted => {
            findings.alarms.push(format!(
                "NODE_ID_MISMATCH: the certificate names Node {named}, but this data directory's \
             Node ID is {persisted}; the daemon refuses to boot"
            ))
        }
        (Ok((_, named)), Ok(None)) => findings.alarms.push(format!(
            "NODE_ID_MISSING: the certificate names Node {named}, but no Node ID is \
             persisted; boot would mint one it does not name"
        )),
        (_, Err(error)) => findings.alarms.push(format!("NODE_ID_UNREADABLE: {error}")),
        _ => {}
    }
    findings.write(out, data_dir)
}

#[derive(Default)]
struct Findings {
    alarms: Vec<String>,
    warnings: Vec<String>,
    /// The only alarm a re-issued certificate cannot cure.
    clock_skew: bool,
}

impl Findings {
    /// Write warnings, alarms and their remedies; returns the alarm count.
    fn write(self, out: &mut impl Write, data_dir: &Path) -> Result<usize> {
        for warning in &self.warnings {
            writeln!(out, "  WARN   {warning}")?;
        }
        for alarm in &self.alarms {
            writeln!(out, "  ALARM  {alarm}")?;
        }
        if self.clock_skew {
            writeln!(
                out,
                "  RECOVERY: synchronize this host's clock with its issuer's (NTP)"
            )?;
        }
        if !self.warnings.is_empty() {
            writeln!(
                out,
                "  RECOVERY: the daemon renews this certificate itself once a third of its \
                 lifetime remains; check that it reaches the CA holder, then force a renewal \
                 with the daemon running:\n  \
                 nexusd-cluster renew-certificate --data-dir {}",
                data_dir.display()
            )?;
        }
        if self.alarms.len() > usize::from(self.clock_skew) {
            writeln!(
                out,
                "  RECOVERY: re-enroll so the CA holder re-issues this Node's certificate for \
                 its persisted Node ID:\n  \
                 nexusd-cluster enroll <founder_host:port> <join_token> --data-dir {}",
                data_dir.display()
            )?;
        }
        if self.alarms.is_empty() && self.warnings.is_empty() {
            writeln!(out, "  OK")?;
        }
        writeln!(out)?;
        Ok(self.alarms.len())
    }
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

/// Report which CA the bundle carries, in the form operator grants pin, and
/// whether it signs the Node certificate.
fn write_authority(
    out: &mut impl Write,
    leaf: &X509Certificate<'_>,
    ca_pem: &[u8],
) -> Result<bool> {
    let ca_der = lib::transport_primitives::first_certificate_der(ca_pem, "cluster CA").ok();
    let Some((_, ca)) = ca_der
        .as_deref()
        .and_then(|der| X509Certificate::from_der(der).ok())
    else {
        writeln!(out, "  ca          = no X.509 certificate in the CA bundle")?;
        return Ok(false);
    };
    let signed = lib::transport_primitives::authorship::cert_signed_by(leaf, &ca);
    writeln!(
        out,
        "  ca          = {} sha256={} ({} this certificate; valid until {})",
        ca.subject(),
        super::certificate_sha256_hex(ca_pem)?,
        if signed { "signs" } else { "does NOT sign" },
        ca.validity().not_after
    )?;
    Ok(signed)
}

/// Discover allocated replicas, including those whose databases are unavailable.
fn discover_zones(data_dir: &Path, zone_filter: Option<&str>) -> Result<Vec<(String, PathBuf)>> {
    let mut zones: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(data_dir)
        .with_context(|| format!("doctor: read_dir({})", data_dir.display()))?
    {
        let entry = entry?;
        if nexus_raft::node_storage::is_host_entry(data_dir, &entry.file_name())? {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if zone_filter.is_some_and(|requested| requested != name) {
            continue;
        }
        let path = entry.path();
        if path.is_dir()
            && (nexus_raft::raft::ZonePersistence::has_replica_record(&path)?
                || (zone_filter.is_some() && path.join("sm").is_file()))
        {
            zones.push((name, path.join("raft")));
        }
    }
    zones.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(zones)
}

pub(super) fn stopped_replica(
    data_dir: &Path,
    zone: &str,
) -> Result<nexus_raft::raft::ZonePersistence> {
    anyhow::ensure!(
        !discover_zones(data_dir, Some(zone))?.is_empty(),
        "no zone '{zone}' found under {}",
        data_dir.display()
    );
    Ok(nexus_raft::raft::ZonePersistence::open(data_dir, zone)?)
}

pub(super) fn published_mounts(data_dir: &Path, selected: Option<&str>) -> Result<()> {
    let mut images = Vec::new();
    for (zone, _) in discover_zones(data_dir, selected)? {
        let replica = nexus_raft::raft::ZonePersistence::open(data_dir, &zone)?;
        let image = nexus_raft::raft::mount_parent::inspect_published_mounts(&replica)
            .with_context(|| format!("inspect published mounts for '{zone}'"))?;
        images.push(image);
    }
    let mut out = std::io::stdout().lock();
    if let Some(zone) = selected {
        let image = images
            .first()
            .with_context(|| format!("no zone '{zone}' found under {}", data_dir.display()))?;
        serde_json::to_writer(&mut out, image)?;
    } else {
        serde_json::to_writer(&mut out, &images)?;
    }
    writeln!(out)?;
    Ok(())
}

pub(super) fn file_records(data_dir: &Path, zone: &str) -> Result<()> {
    let replica = stopped_replica(data_dir, zone)?;
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut started = false;
    let source = nexus_raft::raft::visit_file_records(&replica, |row| {
        out.write_all(if started { b"," } else { br#"{"files":["# })?;
        started = true;
        serde_json::to_writer(&mut out, &row)?;
        Ok(())
    })?;
    if !started {
        out.write_all(br#"{"files":["#)?;
    }
    out.write_all(br#"],"source":"#)?;
    serde_json::to_writer(&mut out, &source)?;
    out.write_all(b"}\n")?;
    out.flush()?;
    Ok(())
}

/// Audit each zone's persisted Raft state; returns the number alarmed.
fn audit_zones(
    data_dir: &Path,
    zone_filter: Option<&str>,
    zones: Vec<(String, PathBuf)>,
) -> Result<usize> {
    use nexus_raft::raft::RaftStorage;

    if zones.is_empty() {
        if let Some(filter) = zone_filter {
            println!(
                "doctor: no zone '{filter}' found under {}",
                data_dir.display()
            );
        } else {
            println!(
                "doctor: no zones found under {} (looking for <zone>/raft/raft.redb)",
                data_dir.display()
            );
        }
        println!();
        return Ok(0);
    }

    let mut alarmed = 0usize;
    for (zone_id, raft_dir) in zones {
        let disk = match RaftStorage::inspect(&raft_dir) {
            Ok(s) => s,
            Err(e) => {
                println!("## zone '{zone_id}'");
                match e {
                    nexus_raft::raft::RaftError::DataDirLocked(_) => {
                        println!("  ALARM  STORAGE_LOCKED: {e}");
                    }
                    _ => println!("  ALARM  STORAGE_UNREADABLE: {e}"),
                }
                println!();
                alarmed += 1;
                continue;
            }
        };
        let state = disk.state;
        let last_log_index = disk.last_index;
        let first_log_index = disk.first_index;

        println!("## zone '{zone_id}'");
        println!(
            "  voters     = {:?}",
            state.conf_state.voters.iter().collect::<Vec<_>>()
        );
        println!(
            "  learners   = {:?}",
            state.conf_state.learners.iter().collect::<Vec<_>>()
        );
        println!("  term       = {}", state.hard_state.term);
        println!("  commit     = {}", state.hard_state.commit);
        println!("  log_first  = {first_log_index}");
        println!("  log_last   = {last_log_index}");

        // Cross-check against the same invariant `bootstrap_or_join_zone`
        // Branch 1 uses — single SSOT for "resumable state".
        if let Err(reason) =
            nexus_raft::distributed_coordinator::check_zone_resumable_from_indices(last_log_index)
        {
            alarmed += 1;
            println!(
                "  ALARM  STALE_LOG: {reason}\n  \
                 RECOVERY: stop the daemon, then either\n  \
                 (a) run `nexusd-cluster join <leader_node_id>@<leader_addr> {zone_id} \
                 /<mount> --data-dir <data_dir> --no-tls` against the leader, then restart, or\n  \
                 (b) `rm -rf {raft_dir_parent}` (this zone only) and restart in static mode.",
                raft_dir_parent = raft_dir
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| zone_id.clone()),
            );
        } else {
            println!("  OK");
        }
        println!();
    }
    Ok(alarmed)
}

/// `doctor --live`: replication health of the RUNNING daemon at `endpoint`.
///
/// The daemon supplies replica progress through `ZoneStatus`. An explicit
/// zone goes directly to the daemon. Without a selector the data directory
/// supplies candidate zones. Live health requires observations from at least
/// one resident replica. The following progress alarms use `stall`:
///
///   * `PEER_STUCK_IN_SNAPSHOT` / `PEER_STUCK_IN_PROBE` — on the leader, a
///     member behind the commit index holds that flow-control state without
///     progress. A caught-up member may stay in `Probe` indefinitely in an idle
///     zone: raft-rs returns it to `Replicate` only on an acknowledged append.
///   * `PEER_REPLICATION_STALLED` — on the leader, a member's matched index
///     stands still behind the commit index.
///   * `PEER_SEND_FAILING` — on the leader, every message to a member has
///     failed, with the reason (a message beyond the member's size bound
///     among them).
///   * `REPLICA_LAGGING` — on a follower or learner, the applied index stands
///     still behind the leader's commit index (from the commit probe; a
///     replica's own commit index cannot show this).
///   * `LEADER_COMMIT_UNKNOWN` — the commit probe has gone unanswered, so the
///     replica's lag cannot be measured.
///   * `LEADER_UNREACHABLE` — no message from the leader.
pub(super) async fn run_live(
    endpoint: &str,
    tls: Option<nexus_raft::transport::TlsConfig>,
    data_dir: &Path,
    zone_filter: Option<&str>,
    stall: std::time::Duration,
) -> Result<()> {
    let zones = match zone_filter {
        Some(zone) => vec![zone.to_owned()],
        None => discover_zones(data_dir, None)?
            .into_iter()
            .map(|(zone, _)| zone)
            .collect(),
    };
    println!(
        "# Doctor (live) — {} zone(s) under {}, via {endpoint}",
        zones.len(),
        data_dir.display()
    );
    println!();
    let mut alarmed = 0usize;
    let mut inspected = 0usize;
    for zone_id in &zones {
        println!("## zone '{zone_id}'");
        let report =
            match nexus_raft::transport::call_zone_status_rpc(endpoint, zone_id, tls.clone(), 10)
                .await
            {
                Ok(status) => audit_replication(&status, stall),
                Err(error) => ReplicationReport {
                    alarms: vec![format!(
                        "DAEMON_UNREACHABLE: ZoneStatus({zone_id}) via {endpoint} failed — is the \
                     daemon running in this environment?  {error}"
                    )],
                    ..ReplicationReport::default()
                },
            };
        for line in &report.lines {
            println!("  {line}");
        }
        for alarm in &report.alarms {
            println!("  ALARM  {alarm}");
        }
        inspected += usize::from(report.inspected);
        if !report.alarms.is_empty() {
            alarmed += 1;
        } else if report.inspected {
            println!("  OK");
        }
        println!();
    }
    println!(
        "Summary: {alarmed} alarmed / {} total zone(s).  {inspected} inspected.  {}",
        zones.len(),
        if alarmed > 0 {
            "A replica that is not fed converges only once the alarm clears."
        } else if inspected == 0 {
            "No resident replica supplied replication facts."
        } else {
            "Replication looks healthy."
        }
    );
    if alarmed > 0 || inspected == 0 {
        std::process::exit(2);
    }
    Ok(())
}

/// What one zone's `ZoneStatus` says about replication.
#[derive(Debug, Default)]
struct ReplicationReport {
    inspected: bool,
    lines: Vec<String>,
    alarms: Vec<String>,
}

/// Judge one zone's replication facts against `stall`. Pure, so the alarm
/// rules are tested without a daemon.
fn audit_replication(
    status: &kernel::kernel::vfs_proto::ZoneStatusResponse,
    stall: std::time::Duration,
) -> ReplicationReport {
    use kernel::kernel::vfs_proto::peer_replication::State;
    use kernel::kernel::vfs_proto::zone_status_response::Presence;

    let mut report = ReplicationReport::default();
    let stall_ms = u64::try_from(stall.as_millis()).unwrap_or(u64::MAX);
    if status.presence() != Presence::Resident {
        report.lines.push(format!(
            "presence   = {:?} (no replica runs here)",
            status.presence()
        ));
        return report;
    }
    let Some(facts) = status.cluster.as_ref() else {
        report.alarms.push(
            "NO_RAFT_FACTS: the daemon withheld the raft facts — this identity is not an \
             operator of the zone"
                .into(),
        );
        return report;
    };
    report.inspected = true;
    let secs = |ms: u64| ms / 1000;
    report.lines.push(format!(
        "leader     = {}  term = {}  commit = {}  applied = {}",
        facts.leader_id, facts.term, facts.commit_index, facts.applied_index
    ));
    if let (Some(reads), Some(writes)) = (
        facts.replica_behind_total,
        facts.committed_not_visible_total,
    ) {
        report.lines.push(format!(
            "visibility refusals since zone start: ReplicaBehind = {reads}  CommittedNotVisible = {writes}"
        ));
    }
    for peer in &facts.peers {
        let lag = facts.commit_index.saturating_sub(peer.matched);
        let role = if peer.learner { "learner" } else { "voter" };
        report.lines.push(format!(
            "peer {} ({role}): {:?} for {}s, matched = {} (lag {lag}), next = {}, \
             matched still for {}s, {} consecutive send failure(s)",
            peer.node_id,
            peer.state(),
            secs(peer.state_age_ms),
            peer.matched,
            peer.next_index,
            secs(peer.stalled_ms),
            peer.send_failures,
        ));
        if peer.send_failing_ms >= stall_ms {
            report.alarms.push(format!(
                "PEER_SEND_FAILING: every message to peer {} ({role}) has failed for {}s \
                 ({} attempts); last: {}. A message too large for the peer is held back \
                 and retried with backoff; it is accepted once the peer runs a build \
                 with the same message bound.",
                peer.node_id,
                secs(peer.send_failing_ms),
                peer.send_failures,
                peer.last_send_error,
            ));
        }
        let stuck_state = match peer.state() {
            State::Snapshot => Some("PEER_STUCK_IN_SNAPSHOT"),
            State::Probe => Some("PEER_STUCK_IN_PROBE"),
            State::Replicate | State::Unknown => None,
        }
        .filter(|_| peer.state_age_ms >= stall_ms && peer.stalled_ms >= stall_ms);
        if let Some(code) = stuck_state {
            let cause = if peer.send_failures > 0 {
                "the leader's log names why each attempt fails (`Raft message send failed` / \
                 `timeout`)"
            } else {
                "no send to it has failed, so the leader is not sending; its log around the \
                 state change names why"
            };
            report.alarms.push(format!(
                "{code}: peer {} ({role}) has held {:?} for {}s at matched {} of commit {} \
                 (lag {lag}, matched still for {}s). RECOVERY: {cause}.",
                peer.node_id,
                peer.state(),
                secs(peer.state_age_ms),
                peer.matched,
                facts.commit_index,
                secs(peer.stalled_ms),
            ));
        } else if peer.stalled_ms >= stall_ms {
            report.alarms.push(format!(
                "PEER_REPLICATION_STALLED: peer {} ({role}) matched {} has not moved for {}s \
                 while the commit index is {} (lag {lag}).",
                peer.node_id,
                peer.matched,
                secs(peer.stalled_ms),
                facts.commit_index,
            ));
        }
    }
    let leads = facts.leader_contact_age_ms == Some(0) && facts.leader_commit_index.is_none();
    if !leads {
        match facts.leader_contact_age_ms {
            Some(age) if age >= stall_ms => report.alarms.push(format!(
                "LEADER_UNREACHABLE: no message from leader {} for {}s.",
                facts.leader_id,
                secs(age)
            )),
            None => report
                .lines
                .push("leader contact: none since the zone became resident".into()),
            Some(_) => {}
        }
        match (facts.leader_commit_index, facts.leader_commit_age_ms) {
            (Some(leader_commit), Some(age)) => {
                let lag = leader_commit.saturating_sub(facts.applied_index);
                report.lines.push(format!(
                    "leader commit = {leader_commit} ({}s ago), replica lag = {lag}, \
                     applied still for {}s",
                    secs(age),
                    secs(facts.stalled_ms)
                ));
                if facts.stalled_ms >= stall_ms {
                    report.alarms.push(format!(
                        "REPLICA_LAGGING: applied {} has not moved for {}s while the leader's \
                         commit is {leader_commit} (lag {lag}); reads here wait for this \
                         node's own writes and fail with the lag. RECOVERY: `doctor --live` on \
                         the leader names this member's replication state.",
                        facts.applied_index,
                        secs(facts.stalled_ms),
                    ));
                }
                if age >= stall_ms {
                    report.alarms.push(format!(
                        "LEADER_COMMIT_UNKNOWN: the leader has not answered this replica's \
                         commit probe for {}s, so its lag cannot be measured.",
                        secs(age)
                    ));
                }
            }
            _ if facts.leader_id != 0 => report
                .lines
                .push("leader commit: commit probe not answered yet".into()),
            _ => {}
        }
    }
    report
}

#[cfg(test)]
mod replication_tests {
    use super::*;
    use kernel::kernel::vfs_proto::{
        peer_replication::State, zone_status_response::Presence, ClusterFacts, PeerReplication,
        ZoneStatusResponse,
    };
    use std::time::Duration;

    fn resident(facts: ClusterFacts) -> ZoneStatusResponse {
        ZoneStatusResponse {
            zone_id: "sharedzone".into(),
            presence: Presence::Resident.into(),
            cluster: Some(facts),
            deletion: None,
        }
    }

    fn alarm_codes(report: &ReplicationReport) -> Vec<&str> {
        report
            .alarms
            .iter()
            .map(|alarm| alarm.split(':').next().unwrap())
            .collect()
    }

    #[test]
    fn reports_visibility_totals_only_when_the_node_supports_them() {
        let report = |facts| audit_replication(&resident(facts), Duration::from_secs(30));
        let legacy = report(ClusterFacts::default());
        assert!(!legacy
            .lines
            .iter()
            .any(|line| line.contains("visibility refusals")));
        for (reads, writes) in [(0, 0), (7, 2)] {
            let observed = report(ClusterFacts {
                replica_behind_total: Some(reads),
                committed_not_visible_total: Some(writes),
                ..Default::default()
            });
            assert!(observed.lines.iter().any(|line| line.contains(&format!(
                "ReplicaBehind = {reads}  CommittedNotVisible = {writes}"
            ))));
            assert_eq!(observed.alarms, legacy.alarms);
        }
    }

    /// The incident: the leader holds a learner in Snapshot while the
    /// learner's own facts look current — both sides now alarm.
    #[test]
    fn a_learner_held_in_snapshot_alarms_on_both_sides() {
        let stall = Duration::from_secs(30);
        let leader = resident(ClusterFacts {
            has_store: true,
            commit_index: 32_775,
            applied_index: 32_775,
            leader_id: 1,
            leader_contact_age_ms: Some(0),
            peers: vec![PeerReplication {
                node_id: 2,
                learner: true,
                state: State::Snapshot.into(),
                matched: 32_756,
                next_index: 32_757,
                state_age_ms: 3_600_000,
                stalled_ms: 3_600_000,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert_eq!(
            alarm_codes(&audit_replication(&leader, stall)),
            ["PEER_STUCK_IN_SNAPSHOT"]
        );

        // The production evidence: the learner rejects every append as too
        // large, and the leader says so instead of retrying in silence.
        let rejecting = resident(ClusterFacts {
            commit_index: 482_384,
            applied_index: 482_384,
            leader_id: 1,
            leader_contact_age_ms: Some(0),
            peers: vec![PeerReplication {
                node_id: 2,
                learner: true,
                state: State::Probe.into(),
                matched: 32_756,
                next_index: 32_757,
                state_age_ms: 1_000,
                stalled_ms: 3_600_000,
                send_failures: 16_681,
                send_failing_ms: 1_140_000,
                last_send_error: "message too large: decoded message length too large".into(),
            }],
            ..Default::default()
        });
        assert_eq!(
            alarm_codes(&audit_replication(&rejecting, stall)),
            ["PEER_SEND_FAILING", "PEER_REPLICATION_STALLED"]
        );

        let learner = resident(ClusterFacts {
            has_store: true,
            commit_index: 32_756,
            applied_index: 32_756,
            leader_id: 1,
            leader_contact_age_ms: Some(19),
            leader_commit_index: Some(32_775),
            leader_commit_age_ms: Some(400),
            stalled_ms: 3_600_000,
            ..Default::default()
        });
        assert_eq!(
            alarm_codes(&audit_replication(&learner, stall)),
            ["REPLICA_LAGGING"]
        );
    }

    /// Production evidence (Windows root, `__control__`, after its restart): an
    /// idle zone leaves a caught-up member in Probe, because raft-rs moves it to
    /// Replicate only on an acknowledged append. Nothing is stuck.
    #[test]
    fn a_caught_up_member_idling_in_probe_does_not_alarm() {
        let stall = Duration::from_secs(30);
        let probe = |matched, stalled_ms| {
            resident(ClusterFacts {
                commit_index: 51,
                applied_index: 51,
                leader_id: 1,
                leader_contact_age_ms: Some(0),
                peers: vec![PeerReplication {
                    node_id: 2,
                    learner: true,
                    state: State::Probe.into(),
                    matched,
                    next_index: matched + 1,
                    state_age_ms: 948_000,
                    stalled_ms,
                    ..Default::default()
                }],
                ..Default::default()
            })
        };
        assert!(audit_replication(&probe(51, 0), stall).alarms.is_empty());

        // The same Probe hold behind the commit index is stuck, and with no
        // failed send the recovery points at the leader, not the transport.
        let stuck = audit_replication(&probe(40, 948_000), stall);
        assert_eq!(alarm_codes(&stuck), ["PEER_STUCK_IN_PROBE"]);
        assert!(stuck.alarms[0].contains("lag 11"), "{}", stuck.alarms[0]);
        assert!(
            stuck.alarms[0].contains("no send to it has failed"),
            "{}",
            stuck.alarms[0]
        );
    }

    #[test]
    fn healthy_and_briefly_lagging_replicas_do_not_alarm() {
        let stall = Duration::from_secs(30);
        let leader = resident(ClusterFacts {
            commit_index: 10,
            leader_contact_age_ms: Some(0),
            peers: vec![PeerReplication {
                node_id: 2,
                state: State::Probe.into(),
                matched: 8,
                state_age_ms: 2_000,
                stalled_ms: 2_000,
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(audit_replication(&leader, stall).alarms.is_empty());
        let follower = resident(ClusterFacts {
            applied_index: 9,
            leader_id: 1,
            leader_contact_age_ms: Some(30),
            leader_commit_index: Some(10),
            leader_commit_age_ms: Some(500),
            stalled_ms: 40,
            ..Default::default()
        });
        assert!(audit_replication(&follower, stall).alarms.is_empty());
    }

    #[test]
    fn an_unanswered_probe_and_a_silent_leader_alarm() {
        let follower = resident(ClusterFacts {
            leader_id: 1,
            leader_contact_age_ms: Some(120_000),
            leader_commit_index: Some(10),
            leader_commit_age_ms: Some(120_000),
            applied_index: 10,
            ..Default::default()
        });
        assert_eq!(
            alarm_codes(&audit_replication(&follower, Duration::from_secs(30))),
            ["LEADER_UNREACHABLE", "LEADER_COMMIT_UNKNOWN"]
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_raft::transport::{generate_node_cert, generate_zone_ca};
    use std::time::{Duration, SystemTime};

    const DAY: Duration = Duration::from_secs(86_400);

    /// A stopped data directory: persisted Node ID plus its TLS bundle.
    fn data_dir(node_id: u64, cert: &[u8], ca: &[u8]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join(".node_id"), node_id.to_be_bytes()).unwrap();
        let tls = directory.path().join("tls");
        std::fs::create_dir_all(&tls).unwrap();
        std::fs::write(tls.join("node.pem"), cert).unwrap();
        std::fs::write(tls.join("ca.pem"), ca).unwrap();
        directory
    }

    /// The current instant on a whole second, the precision of X.509 validity,
    /// so windows built from it and the audit judge the same instant.
    fn now() -> SystemTime {
        let elapsed = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();
        SystemTime::UNIX_EPOCH + Duration::from_secs(elapsed.as_secs())
    }

    fn audit(directory: &tempfile::TempDir, at: SystemTime) -> (usize, String) {
        let mut out = Vec::new();
        let at = at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64;
        let alarms = audit_node_certificate(directory.path(), at, &mut out).unwrap();
        (alarms, String::from_utf8(out).unwrap())
    }

    /// A CA-signed Node certificate with an explicit validity window.
    fn windowed(
        node: u64,
        ca: &[u8],
        ca_key: &[u8],
        from: SystemTime,
        until: SystemTime,
    ) -> Vec<u8> {
        let issuer = rcgen::Issuer::from_ca_cert_pem(
            std::str::from_utf8(ca).unwrap(),
            rcgen::KeyPair::from_pem(std::str::from_utf8(ca_key).unwrap()).unwrap(),
        )
        .unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            lib::transport_primitives::node_identity_uri("root", node)
                .try_into()
                .unwrap(),
        )];
        (params.not_before, params.not_after) = (from.into(), until.into());
        let key = rcgen::KeyPair::generate().unwrap();
        params.signed_by(&key, &issuer).unwrap().pem().into_bytes()
    }

    #[test]
    fn missing_history_is_an_offline_alarm_without_creating_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let mut replica = nexus_raft::raft::ZonePersistence::create(dir.path(), "books").unwrap();
        replica.write_creation_epoch(123).unwrap();
        std::fs::write(replica.sm_path(), b"retained state").unwrap();
        replica.commit();
        std::fs::create_dir(dir.path().join("other")).unwrap();
        std::fs::write(dir.path().join("other/sm"), b"ordinary file").unwrap();
        std::fs::write(dir.path().join("other/raft"), b"ordinary file").unwrap();
        for filter in [None, Some("books")] {
            let zones = discover_zones(dir.path(), filter).unwrap();
            assert_eq!(zones, vec![("books".into(), replica.raft_path())]);
            assert_eq!(audit_zones(dir.path(), filter, zones).unwrap(), 1);
            assert!(!replica.raft_path().exists());
            assert_eq!(std::fs::read(replica.sm_path()).unwrap(), b"retained state");
        }
    }

    #[test]
    fn missing_database_pair_is_reported_by_a_named_or_full_audit() {
        let dir = tempfile::tempdir().unwrap();
        let mut replica = nexus_raft::raft::ZonePersistence::create(dir.path(), "books").unwrap();
        replica.commit();
        std::fs::create_dir(replica.raft_path()).unwrap();
        for only_creation_record in [false, true] {
            if only_creation_record {
                replica.write_creation_epoch(123).unwrap();
                std::fs::remove_dir(replica.raft_path()).unwrap();
            }
            for filter in [None, Some("books")] {
                let zones = discover_zones(dir.path(), filter).unwrap();
                assert_eq!(zones, vec![("books".into(), replica.raft_path())]);
                assert_eq!(audit_zones(dir.path(), filter, zones).unwrap(), 1);
                assert!(!replica.raft_path().join("raft.redb").exists());
                assert!(!replica.sm_path().exists());
            }
        }
    }

    #[test]
    fn a_current_certificate_for_the_persisted_node_is_healthy_in_either_cn_form() {
        let (ca, ca_key) = generate_zone_ca("root").unwrap();
        let (numeric, _) = generate_node_cert(7, "root", &ca, &ca_key, &[], None).unwrap();
        let (alarms, report) = audit(&data_dir(7, &numeric, &ca), now());
        assert_eq!(alarms, 0, "{report}");
        assert!(report.contains("CN=nexus-zone-root-node-7\n"), "{report}");
        // A founder's bootstrap certificate names its host in the CN.
        let host = Some("DESKTOP-K2PHFNR");
        let (cert, _) = generate_node_cert(7, "root", &ca, &ca_key, &[], host).unwrap();
        let (alarms, report) = audit(&data_dir(7, &cert, &ca), now());
        assert_eq!(alarms, 0, "{report}");
        assert!(
            report.contains("CN=nexus-zone-root-node-DESKTOP-K2PHFNR\n"),
            "{report}"
        );
        assert!(
            report.contains("names       = nexus://zone/root/node/7\n"),
            "{report}"
        );
        assert!(report.contains("node_id     = 7\n"), "{report}");
        let pinned = super::super::certificate_sha256_hex(&ca).unwrap();
        assert!(
            report.contains(&format!("sha256={pinned} (signs this")),
            "{report}"
        );
        assert!(
            report.contains("  OK\n") && !report.contains("RECOVERY"),
            "{report}"
        );
    }

    #[test]
    fn a_certificate_naming_another_node_is_diagnosed_with_the_reenroll_remedy() {
        let (ca, ca_key) = generate_zone_ca("root").unwrap();
        let (cert, _) =
            generate_node_cert(6272818444033277711, "root", &ca, &ca_key, &[], None).unwrap();
        let directory = data_dir(6536933648025587040, &cert, &ca);
        let (alarms, report) = audit(&directory, now());
        assert_eq!(alarms, 1, "{report}");
        assert!(
            report.contains(
                "ALARM  NODE_ID_MISMATCH: the certificate names Node 6272818444033277711, but \
                 this data directory's Node ID is 6536933648025587040"
            ),
            "{report}"
        );
        let remedy = format!(
            "nexusd-cluster enroll <founder_host:port> <join_token> --data-dir {}",
            directory.path().display()
        );
        assert!(report.contains(&remedy), "{report}");
    }

    #[test]
    fn the_validity_window_and_the_issuing_ca_are_diagnosed() {
        let (ca, ca_key) = generate_zone_ca("root").unwrap();
        let now = now();

        let expired = windowed(7, &ca, &ca_key, now - 100 * DAY, now - DAY);
        let (alarms, report) = audit(&data_dir(7, &expired, &ca), now);
        assert_eq!(alarms, 1, "{report}");
        assert!(report.contains("ALARM  CERT_EXPIRED: expired "), "{report}");
        assert!(report.contains("nexusd-cluster enroll"), "{report}");

        // Issued by a CA host whose clock runs two minutes ahead of this one.
        let ahead = windowed(7, &ca, &ca_key, now + Duration::from_secs(120), now + DAY);
        let (alarms, report) = audit(&data_dir(7, &ahead, &ca), now);
        assert_eq!(alarms, 1, "{report}");
        assert!(
            report.contains("ALARM  CERT_NOT_YET_VALID: valid only from "),
            "{report}"
        );
        assert!(
            report.contains("RECOVERY: synchronize this host's clock"),
            "{report}"
        );
        assert!(!report.contains("nexusd-cluster enroll"), "{report}");

        let expiring = windowed(7, &ca, &ca_key, now - DAY, now + 3 * DAY);
        let (alarms, report) = audit(&data_dir(7, &expiring, &ca), now);
        assert_eq!(alarms, 0, "{report}");
        assert!(
            report.contains("WARN   CERT_EXPIRING: expires in 3 day(s)"),
            "{report}"
        );
        assert!(
            report.contains("nexusd-cluster renew-certificate --data-dir")
                && !report.contains("nexusd-cluster enroll"),
            "{report}"
        );

        let (foreign, foreign_key) = generate_zone_ca("root").unwrap();
        let (outsider, _) =
            generate_node_cert(7, "root", &foreign, &foreign_key, &[], None).unwrap();
        let (alarms, report) = audit(&data_dir(7, &outsider, &ca), now);
        assert_eq!(alarms, 1, "{report}");
        assert!(
            report.contains("ALARM  CERT_UNTRUSTED: the CA at ")
                && report.contains("does not sign this certificate"),
            "{report}"
        );
        assert!(
            report.contains("(does NOT sign this certificate"),
            "{report}"
        );
    }

    #[test]
    fn a_node_without_a_certificate_has_nothing_to_audit() {
        let directory = tempfile::tempdir().unwrap();
        let (alarms, report) = audit(&directory, now());
        assert_eq!(alarms, 0);
        assert!(report.contains("  none at "), "{report}");
    }
}
