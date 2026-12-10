use super::*;
use kernel::kernel::vfs_proto::{BatchReadItemResponse, ReadFromDeviceRequest, SetattrRequest};

fn item(path: &str, offset: u64, length: Option<u64>) -> BatchReadItemRequest {
    BatchReadItemRequest {
        path: path.into(),
        offset,
        length,
    }
}

async fn from_device(
    client: &mut Vfs,
    id: u64,
    items: Vec<BatchReadItemRequest>,
) -> Result<Vec<BatchReadItemResponse>, tonic::Status> {
    client
        .rpc()
        .read_from_device(ReadFromDeviceRequest {
            device_id: id,
            items,
            ..Default::default()
        })
        .await
        .map(|r| r.into_inner().results)
}

fn bytes(row: &BatchReadItemResponse) -> &[u8] {
    assert!(
        !row.is_error,
        "{}",
        String::from_utf8_lossy(&row.error_payload)
    );
    &row.content
}

fn code(row: &BatchReadItemResponse) -> i64 {
    assert!(row.is_error && row.content.is_empty());
    serde_json::from_slice::<serde_json::Value>(&row.error_payload).unwrap()["code"]
        .as_i64()
        .unwrap()
}

pub(crate) async fn assert_device_bytes(client: &mut Vfs, id: u64, path: &str, expected: &[u8]) {
    let rows = from_device(client, id, vec![item(path, 0, None)])
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(bytes(&rows[0]), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two enrolled members and a signed native connector"]
async fn reads_select_a_device_through_either_agent_endpoint() {
    const ALIAS: &str = "/shared/agents/files/report";
    const PRIVATE: &str = "/agents/files/private";
    const AUTHORED: &str = "/agents/files/authored";
    const PIPE: &str = "/agents/files/queue";
    let mut disks = enroll_reader(true, &[DIRECTORY, REPORT, ALIAS, AUTHORED, PIPE]).await;
    let ids = disks.each_ref().map(|d| d.member.get());
    let contents = [b"red".as_slice(), b"blue"];
    for (disk, data) in disks.iter().zip(contents) {
        std::fs::write(disk.host.disk.join("report"), data).unwrap();
        std::fs::write(disk.host.disk.join("private"), b"private").unwrap();
    }
    for disk in &mut disks {
        wait_for_report(&mut disk.client).await;
        for (id, expected) in ids.into_iter().zip(contents) {
            assert_device_bytes(&mut disk.client, id, REPORT, expected).await;
            let rows = from_device(
                &mut disk.client,
                id,
                vec![
                    item(REPORT, 1, Some(1)),
                    item(PRIVATE, 0, None),
                    item(ALIAS, 0, None),
                    item(REPORT, u64::MAX, Some(8)),
                    item(REPORT, 0, Some(0)),
                    item(PRIVATE, 0, Some(0)),
                ],
            )
            .await
            .unwrap();
            assert_eq!(rows.len(), 6);
            assert_eq!(bytes(&rows[0]), &expected[1..2]);
            assert_eq!(
                code(&rows[1]),
                contracts::RpcErrorCode::PermissionError as i64
            );
            assert_eq!(bytes(&rows[2]), expected);
            assert!(bytes(&rows[3]).is_empty() && bytes(&rows[4]).is_empty());
            assert_eq!(
                code(&rows[5]),
                contracts::RpcErrorCode::PermissionError as i64
            );
        }
        let unknown = (1..).find(|id| !ids.contains(id)).unwrap();
        let rows = from_device(&mut disk.client, unknown, vec![item(REPORT, 0, None)])
            .await
            .unwrap();
        assert_eq!(code(&rows[0]), contracts::RpcErrorCode::InvalidPath as i64);
        assert_eq!(
            from_device(&mut disk.client, 0, vec![item(REPORT, 0, None)])
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    let parked = disks[0].host.root.path().join("parked");
    std::fs::rename(&disks[0].host.disk, &parked).unwrap();
    for disk in &mut disks {
        let healthy = from_device(&mut disk.client, ids[1], vec![item(REPORT, 0, None)])
            .await
            .unwrap();
        assert_eq!(bytes(&healthy[0]), contents[1]);
        let down = from_device(&mut disk.client, ids[0], vec![item(REPORT, 0, None)])
            .await
            .unwrap();
        assert_ne!(code(&down[0]), contracts::RpcErrorCode::FileNotFound as i64);
    }
    std::fs::rename(parked, &disks[0].host.disk).unwrap();
    std::fs::remove_file(disks[0].host.disk.join("report")).unwrap();
    for disk in &mut disks {
        let missing = from_device(
            &mut disk.client,
            ids[0],
            vec![item(REPORT, 0, None), item(REPORT, 0, Some(0))],
        )
        .await
        .unwrap();
        assert_eq!(missing.len(), 2);
        for row in missing {
            assert_eq!(code(&row), contracts::RpcErrorCode::FileNotFound as i64);
        }
        assert_eq!(
            disk.client.read_file(REPORT, "").await.unwrap(),
            contents[1]
        );
    }
    let tls = disks[0].host.root.path().join("data/tls");
    let config = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: std::fs::read(tls.join("ca.pem")).unwrap(),
            cert_pem: std::fs::read(tls.join("node.pem")).unwrap(),
            key_pem: std::fs::read(tls.join("node-key.pem")).unwrap(),
        }),
        ..Default::default()
    };
    let mut writer = selected_client(disks[0].host.port, disks[0].member, &config)
        .await
        .unwrap();
    writer.write_file(AUTHORED, b"authored", "").await.unwrap();
    let created = writer
        .rpc()
        .setattr(SetattrRequest {
            path: PIPE.into(),
            entry_type: i32::from(kernel::meta_store::DT_PIPE),
            capacity: 65_536,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!created.is_error, "{created:?}");
    writer.write_file(PIPE, b"queued", "").await.unwrap();
    std::fs::write(disks[1].host.disk.join("authored"), b"shadow").unwrap();
    for disk in &mut disks {
        let rows = from_device(
            &mut disk.client,
            ids[1],
            vec![
                item(AUTHORED, 0, None),
                item(AUTHORED, 0, Some(0)),
                item(PIPE, 0, None),
            ],
        )
        .await
        .unwrap();
        for row in rows {
            assert_eq!(code(&row), contracts::RpcErrorCode::InvalidPath as i64);
        }
        let point = from_device(&mut disk.client, ids[1], vec![item(PIPE, 0, None)])
            .await
            .unwrap();
        assert_eq!(code(&point[0]), contracts::RpcErrorCode::InvalidPath as i64);
    }
    assert_eq!(
        disks[0].client.read_file(PIPE, "").await.unwrap(),
        b"queued"
    );
}
