//! Cross-backend reads of files previously written by a different node.
#![cfg(feature = "driver-cas-local")]

use std::sync::Arc;

use backends::storage::cas_local::CasLocalBackend;
use kernel::abc::object_store::ObjectStore;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext, ReadRequest, WriteRequest};
use kernel::meta_store::{LocalMetaStore, MetaStore};

fn mount(
    address: &str,
    backend: Arc<dyn ObjectStore>,
    store: &Arc<LocalMetaStore>,
    ctx: &OperationContext,
) -> Kernel {
    let kernel = Kernel::new();
    kernel.set_self_address(address);
    kernel
        .mount(
            "/",
            MountOptions::new(ctx, backend.name())
                .with_backend(backend.clone())
                .with_metastore(store.clone()),
        )
        .unwrap();
    kernel
}

#[test]
fn a_local_content_hash_serves_confirmed_bytes_when_the_writer_is_offline() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let store = Arc::new(LocalMetaStore::in_memory().unwrap());
    let bytes = b"verified copy";
    let path = "/ledger";
    let first = Arc::new(CasLocalBackend::new(&dir.path().join("first"), false).unwrap());
    let writer = mount("writer:2126", first, &store, &ctx);
    let write = WriteRequest {
        path: path.into(),
        content: bytes.to_vec(),
        offset: 0,
    };
    writer.sys_write(&[write], &ctx).pop().unwrap().unwrap();
    let row = store.get(path).unwrap().unwrap();
    assert_eq!(row.last_writer_address.as_deref(), Some("writer:2126"));
    drop(writer);

    let second = Arc::new(CasLocalBackend::new(&dir.path().join("second"), false).unwrap());
    let copy = second.write_content(bytes, "", &ctx, 0).unwrap();
    assert_eq!(row.content_id.as_deref(), Some(copy.content_id.as_str()));
    let reader = mount("reader:2126", second, &store, &ctx);
    let request = ReadRequest {
        path: path.into(),
        offset: 2,
        len: Some(4),
        timeout_ms: 0,
    };
    let read = reader.sys_read(&[request], &ctx).pop().unwrap().unwrap();
    assert_eq!(read.data.unwrap(), bytes[2..6]);
    assert_eq!(
        reader.read_local_path_content(path, &ctx).unwrap().unwrap(),
        bytes
    );
    assert_eq!(reader.read_local_zone_content("root", path).unwrap(), bytes);
}

#[cfg(feature = "driver-path-local")]
#[test]
fn a_native_write_does_not_refer_to_an_unrelated_immutable_object_with_the_same_name() {
    use backends::storage::path_local::PathLocalBackend;
    let dir = tempfile::tempdir().unwrap();
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let store = Arc::new(LocalMetaStore::in_memory().unwrap());
    let cas = Arc::new(CasLocalBackend::new(&dir.path().join("cas"), false).unwrap());
    let old = b"file from CAS";
    let confirmed = b"file from PAS";
    let independent = cas.write_content(old, "", &ctx, 0).unwrap();
    let path = format!("/{}", independent.content_id);

    let disk = Arc::new(PathLocalBackend::new(&dir.path().join("disk"), false).unwrap());
    let writer = mount("writer:2126", disk, &store, &ctx);
    let write = WriteRequest {
        path: path.clone(),
        content: confirmed.to_vec(),
        offset: 0,
    };
    writer.sys_write(&[write], &ctx).pop().unwrap().unwrap();
    let row = store.get(&path).unwrap().unwrap();
    assert_eq!(
        row.content_id.as_deref(),
        Some(independent.content_id.as_str())
    );
    assert_eq!(row.size, old.len() as u64);
    assert_eq!(row.last_writer_address.as_deref(), Some("writer:2126"));
    assert_eq!(
        std::fs::read(dir.path().join("disk").join(&independent.content_id)).unwrap(),
        confirmed
    );
    drop(writer);

    let reader = mount("reader:2126", cas, &store, &ctx);
    let request = ReadRequest {
        path: path.clone(),
        offset: 0,
        len: None,
        timeout_ms: 0,
    };
    let read = reader.sys_read(&[request], &ctx).pop().unwrap();
    if let Ok(read) = read {
        assert_eq!(
            read.data.unwrap(),
            confirmed,
            "the published write must determine successful bytes"
        );
    }
    assert!(reader.read_local_path_content(&path, &ctx).is_err());
    assert!(reader.read_local_zone_content("root", &path).is_err());
}
