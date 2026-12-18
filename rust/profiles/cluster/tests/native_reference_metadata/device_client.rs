use super::authorized_reader::{enroll_reader_with_bundle, wait_for_report};
use std::{path::Path, process::Command};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires npm ci in clients/node and the signed native connector"]
async fn node_client_reads_namesakes_through_either_endpoint() {
    let (mut disks, credential) =
        enroll_reader_with_bundle(true, &["/agents/files", "/agents/files/report"]).await;
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../clients/node/test/fixtures/read-device-files.mjs");
    let mut node = Command::new("node");
    node.arg(script).arg(credential);
    for (disk, data) in disks.iter_mut().zip([b"red".as_slice(), b"blue"]) {
        std::fs::write(disk.host.disk.join("report"), data).unwrap();
        wait_for_report(&mut disk.client).await;
        node.arg(disk.host.address().to_string())
            .arg(disk.member.to_string());
    }
    let output = node.output().expect("start the Node client");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
