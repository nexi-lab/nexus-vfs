//! Encode the complete mount registry within the configured CallResponse budget.
use kernel::kernel::vfs_proto::CallResponse;
use kernel::kernel::Kernel;
use kernel::meta_store::MetaStoreError;
use serde::Serialize;
use std::collections::BTreeSet;
use std::ops::ControlFlow;
use tonic::{Response, Status};

#[derive(Serialize, Default)]
struct Listing {
    result: BTreeSet<String>,
}

pub(super) fn response(kernel: &Kernel, limit: usize) -> Result<Response<CallResponse>, Status> {
    let mut listing = Listing::default();
    let mut size = br#"{"result":[]}"#.len();
    // Field 1 is the payload. Protobuf omits is_error=false.
    let fits = |size: usize| size.saturating_add(1 + prost::length_delimiter_len(size)) <= limit;
    let too_large = || {
        Status::resource_exhausted(format!(
            "complete mount registry exceeds the {limit}-byte response limit"
        ))
    };
    if !fits(size) {
        return Err(too_large());
    }
    let mut scratch = Vec::new();
    let mut oversized = false;
    kernel
        .vfs_router_arc()
        .visit_mount_keys(|key| {
            if !listing.result.contains(&key) {
                scratch.clear();
                serde_json::to_writer(&mut scratch, &key).expect("serializing a string to memory");
                size = size.saturating_add(scratch.len() + usize::from(!listing.result.is_empty()));
                if !fits(size) {
                    oversized = true;
                    return ControlFlow::Break(());
                }
                listing.result.insert(key);
            }
            ControlFlow::Continue(())
        })
        .map_err(|error| match error {
            MetaStoreError::Unavailable(_) | MetaStoreError::Visibility(_) => {
                Status::unavailable(error.to_string())
            }
            _ => Status::internal(error.to_string()),
        })?;
    if oversized {
        return Err(too_large());
    }
    let mut payload = Vec::with_capacity(size);
    serde_json::to_writer(&mut payload, &listing).expect("serializing a mount list to memory");
    debug_assert_eq!(payload.len(), size);
    Ok(Response::new(CallResponse {
        payload,
        is_error: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn enforces_the_encoded_response_limit_and_preserves_sorted_keys() {
        let kernel = Kernel::new();
        let router = kernel.vfs_router_arc();
        for name in ["/book", "/books/本", "/books/quoted\"", "/back\\slash"] {
            router.add_mount(name, "library", None, false);
        }
        let expected = serde_json::json!({"result": kernel.get_mount_points()});
        let unlimited = response(&kernel, usize::MAX).unwrap().into_inner();
        let bytes = unlimited.encoded_len();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&unlimited.payload).unwrap(),
            expected
        );
        assert_eq!(response(&kernel, bytes).unwrap().into_inner(), unlimited);
        assert_eq!(
            response(&kernel, bytes - 1).unwrap_err().code(),
            tonic::Code::ResourceExhausted
        );
        assert_eq!(
            response(&Kernel::new(), 1).unwrap_err().code(),
            tonic::Code::ResourceExhausted
        );
    }
    #[tokio::test]
    async fn configured_grpc_limit_applies_to_the_complete_registry() {
        use crate::grpc::{build_vfs_routes, DataPlaneReady};
        use kernel::kernel::vfs_proto::{
            nexus_vfs_service_client::NexusVfsServiceClient, CallRequest,
        };
        use std::sync::Arc;
        use tokio_stream::wrappers::TcpListenerStream;
        let kernel = Arc::new(Kernel::new());
        let router = kernel.vfs_router_arc();
        router.add_mount("/books", "library", None, false);
        let expected = response(&kernel, usize::MAX).unwrap().into_inner();
        let routes = build_vfs_routes(
            kernel,
            Arc::new(crate::auth::NoAuth),
            Default::default(),
            DataPlaneReady::open(),
            expected.encoded_len(),
            "test",
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_routes(routes)
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        let mut client = NexusVfsServiceClient::connect(format!("http://{address}"))
            .await
            .unwrap();
        let request = CallRequest {
            method: "get_mount_points".into(),
            ..Default::default()
        };
        assert_eq!(
            client.call(request.clone()).await.unwrap().into_inner(),
            expected
        );
        router.add_mount("/notes", "library", None, false);
        let status = client.call(request.clone()).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        assert!(status.message().contains("complete mount registry"));
        router.remove("/notes", "library");
        assert_eq!(client.call(request).await.unwrap().into_inner(), expected);
        drop(client);
        stop.send(()).unwrap();
        server.await.unwrap();
    }
}
