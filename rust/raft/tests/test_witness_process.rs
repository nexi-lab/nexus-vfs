//! The `nexus-witness` process: configured through its environment, admitted
//! to a founder's zone, asked to stop, and started again on what it kept.

#![cfg(all(feature = "grpc", has_protos))]

mod common;
#[path = "common/stop_request.rs"]
mod stop_request;
#[path = "common/zone_cluster.rs"]
mod zone_cluster;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use nexus_raft::prelude::Command as ZoneCommand;
use nexus_raft::ZoneManager;
use tempfile::TempDir;
use zone_cluster::*;

const HOSTNAME: &str = "witness-under-test";

/// A witness's durable identity as the process derives it: the id from its
/// hostname, the data directory and the address from its environment.
struct WitnessHome {
    id: u64,
    dir: TempDir,
    bind: String,
    seed: String,
}

/// A running `nexus-witness`, killed on drop wherever it happens to be;
/// [`WitnessProcess::stop`] asks it to stop first.
struct WitnessProcess {
    child: Child,
    log: PathBuf,
}

impl WitnessHome {
    fn new(founder: &Node) -> Self {
        Self {
            id: nexus_raft::transport::hostname_to_node_id(HOSTNAME),
            dir: TempDir::new().expect("witness dir"),
            bind: common::node_bind_addr(),
            seed: founder.bind.clone(),
        }
    }

    /// Start the process with `ZONE` as its boot zone and the log filter it
    /// has when its operator sets none. Its output goes to a file, which a
    /// process that logs this much cannot fill.
    async fn start(&self, run: &str) -> WitnessProcess {
        wait_until_bindable(&self.bind).await;
        let log = self.dir.path().join(format!("{run}.log"));
        let output = std::fs::File::create(&log).expect("witness log");
        let mut command = Command::new(env!("CARGO_BIN_EXE_nexus-witness"));
        command
            .env("NEXUS_HOSTNAME", HOSTNAME)
            .env("NEXUS_BIND_ADDR", &self.bind)
            .env("NEXUS_DATA_DIR", self.dir.path().join("data"))
            .env("NEXUS_PEERS", &self.seed)
            .env("NEXUS_FEDERATION_ZONES", ZONE)
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(output.try_clone().expect("witness log"))
            .stderr(output);
        stop_request::own_process_group(&mut command);
        WitnessProcess {
            child: command.spawn().expect("spawn nexus-witness"),
            log,
        }
    }
}

impl WitnessProcess {
    fn output(&self) -> String {
        String::from_utf8_lossy(&std::fs::read(&self.log).expect("witness log")).into_owned()
    }

    /// Ask the witness to stop and wait for it to exit. It has then released
    /// its zones' stores.
    async fn stop(mut self) -> String {
        let Some(status) = stop_request::stop(&mut self.child, BUDGET).await else {
            panic!(
                "the witness still runs {BUDGET:?} after it was asked to stop:\n{}",
                self.output()
            )
        };
        let output = self.output();
        assert!(
            status.success(),
            "the witness ended its stop with {status}:\n{output}"
        );
        output
    }
}

impl Drop for WitnessProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("witness output at test failure:\n{}", self.output());
        }
    }
}

/// With the founder and the witness as its two voters, the zone commits only
/// with the witness's ack.
async fn commits(founder: &ZoneManager, key: &str) -> bool {
    consensus(founder)
        .propose(ZoneCommand::SetMetadata {
            key: key.to_string(),
            value: key.as_bytes().to_vec(),
        })
        .await
        .is_ok()
}

/// The witness process joins its boot zone as a voter and acks the founder's
/// writes. Asked to stop, it releases its zones and exits cleanly; started
/// again on the same directory it resumes the zone and acks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witness_asked_to_stop_exits_cleanly_and_resumes_its_zone_at_the_next_start() {
    let founder = Node::new();
    let founder_zm = found(&founder, Vec::new()).await;
    let witness = WitnessHome::new(&founder);

    let first = witness.start("first").await;
    eventually("the witness to join as a voter", || async {
        let mut voters = consensus(&founder_zm).voters();
        voters.sort_unstable();
        let mut expected = vec![founder.id, witness.id];
        expected.sort_unstable();
        voters == expected
    })
    .await;
    eventually("the zone to commit with the witness", || {
        commits(&founder_zm, "/with-the-witness")
    })
    .await;
    let output = first.stop().await;
    assert!(
        output.contains("All witness zones shut down"),
        "the witness released its zones:\n{output}"
    );

    let resumed = witness.start("resumed").await;
    eventually("the zone to commit with the restarted witness", || {
        commits(&founder_zm, "/with-the-restarted-witness")
    })
    .await;
    resumed.stop().await;
    stop(founder_zm).await;
}
