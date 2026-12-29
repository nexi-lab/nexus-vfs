//! Conditional file calls shared by blocking and asynchronous clients.

use crate::kernel::conditional_content::{
    ConditionalContentError, ConditionalContentResult, VersionedContent,
};
use crate::kernel::{vfs_proto, KernelError};
use tonic::transport::Channel;
use tonic::Request;
use vfs_proto::{
    conditional_content_failure::Kind, nexus_vfs_service_client::NexusVfsServiceClient,
    read_versioned_response, write_if_version_response,
};

use super::RpcTransport;

/// Append one complete WAL frame. A missing reply may have committed.
/// A retry must keep the same request ID and content, even after reconnect.
/// Never fall back to Write on a server that lacks this method.
pub async fn write_stream_once(
    client: &mut NexusVfsServiceClient<Channel>,
    request: Request<vfs_proto::WriteStreamOnceRequest>,
) -> Result<u64, ConditionalContentError> {
    if request.get_ref().request_id.is_empty() {
        return Err(failed("missing stream request id".into()));
    }
    let response = client
        .write_stream_once(request)
        .await
        .map_err(write_error)?;
    decode_append(response.into_inner())
}

fn decode_append(
    response: vfs_proto::WriteStreamOnceResponse,
) -> Result<u64, ConditionalContentError> {
    use vfs_proto::write_stream_once_response::Outcome;
    match response.outcome {
        Some(Outcome::Offset(offset)) if offset < u64::MAX => Ok(offset),
        Some(Outcome::ReceiptExpired(true)) => Err(ConditionalContentError::Failed(
            crate::kernel::KernelError::StreamReceiptExpired,
        )),
        Some(Outcome::Failure(error)) => Err(decode_failure(error)),
        _ => Err(ConditionalContentError::Unknown(
            "missing or invalid stream offset".into(),
        )),
    }
}

/// Read a coherent image using the caller's configured channel and request envelope.
/// Authentication metadata, deadlines and message limits remain caller-owned.
pub async fn read_versioned(
    client: &mut NexusVfsServiceClient<Channel>,
    request: Request<vfs_proto::ReadVersionedRequest>,
) -> Result<Option<VersionedContent>, ConditionalContentError> {
    let response = client
        .read_versioned(request)
        .await
        .map_err(read_error)?
        .into_inner();
    decode_read(response)
}

pub(super) fn decode_read(
    response: vfs_proto::ReadVersionedResponse,
) -> Result<Option<VersionedContent>, ConditionalContentError> {
    match response.outcome {
        Some(read_versioned_response::Outcome::Snapshot(snapshot))
            if !snapshot.version.is_empty() =>
        {
            Ok(Some(VersionedContent {
                content: snapshot.content,
                version: snapshot.version,
            }))
        }
        Some(read_versioned_response::Outcome::Absent(_)) => Ok(None),
        Some(read_versioned_response::Outcome::Failure(error)) => Err(decode_failure(error)),
        _ => Err(failed("invalid versioned-content response".into())),
    }
}

/// Submit one complete replacement using the caller's authenticated request.
/// Lost or malformed replies remain Unknown; consumers resolve them by readback.
pub async fn write_if_version(
    client: &mut NexusVfsServiceClient<Channel>,
    request: Request<vfs_proto::WriteIfVersionRequest>,
) -> Result<ConditionalContentResult, ConditionalContentError> {
    validate_expected_version(request.get_ref().expected_version.as_deref())?;
    let response = client
        .write_if_version(request)
        .await
        .map_err(write_error)?
        .into_inner();
    decode_write(response)
}

pub(super) fn decode_write(
    response: vfs_proto::WriteIfVersionResponse,
) -> Result<ConditionalContentResult, ConditionalContentError> {
    match response.outcome {
        Some(write_if_version_response::Outcome::CommittedVersion(version))
            if !version.is_empty() =>
        {
            Ok(ConditionalContentResult::Committed { version })
        }
        Some(write_if_version_response::Outcome::Conflict(conflict))
            if conflict
                .current_version
                .as_ref()
                .is_none_or(|version| !version.is_empty()) =>
        {
            Ok(ConditionalContentResult::Conflict {
                current_version: conflict.current_version,
            })
        }
        Some(write_if_version_response::Outcome::Failure(error)) => Err(decode_failure(error)),
        _ => Err(ConditionalContentError::Unknown(
            "invalid conditional-write response".into(),
        )),
    }
}

impl RpcTransport {
    /// Commit an identified frame once, returning its authoritative offset.
    pub fn write_stream_once(
        &self,
        path: &str,
        content: &[u8],
        request_id: &[u8],
    ) -> Result<u64, ConditionalContentError> {
        self.block_on(write_stream_once(
            &mut self.client(),
            Request::new(vfs_proto::WriteStreamOnceRequest {
                path: path.into(),
                content: content.to_vec(),
                auth_token: self.auth_token.clone(),
                request_id: request_id.to_vec(),
            }),
        ))
    }

    /// Read one coherent file image and its opaque committed revision.
    pub fn read_versioned(
        &self,
        path: &str,
    ) -> Result<Option<VersionedContent>, ConditionalContentError> {
        self.block_on(read_versioned(
            &mut self.client(),
            Request::new(vfs_proto::ReadVersionedRequest {
                path: path.into(),
                auth_token: self.auth_token.clone(),
            }),
        ))
    }

    /// Replace the complete file once. Resolve uncertain outcomes through readback.
    pub fn write_if_version(
        &self,
        path: &str,
        content: &[u8],
        expected_version: Option<&[u8]>,
    ) -> Result<ConditionalContentResult, ConditionalContentError> {
        self.block_on(write_if_version(
            &mut self.client(),
            Request::new(vfs_proto::WriteIfVersionRequest {
                path: path.into(),
                content: content.to_vec(),
                auth_token: self.auth_token.clone(),
                expected_version: expected_version.map(<[u8]>::to_vec),
            }),
        ))
    }
}

#[test]
fn stream_delivery_requires_explicit_offset_even_when_zero() {
    use vfs_proto::{write_stream_once_response::Outcome, WriteStreamOnceResponse};
    let decode = |outcome| decode_append(WriteStreamOnceResponse { outcome });
    assert_eq!(decode(Some(Outcome::Offset(0))).unwrap(), 0);
    assert!(matches!(
        decode(Some(Outcome::ReceiptExpired(true))),
        Err(ConditionalContentError::Failed(
            crate::kernel::KernelError::StreamReceiptExpired
        ))
    ));
    for incomplete in [
        None,
        Some(Outcome::ReceiptExpired(false)),
        Some(Outcome::Offset(u64::MAX)),
        Some(Outcome::Failure(
            vfs_proto::ConditionalContentFailure::default(),
        )),
    ] {
        assert!(matches!(
            decode(incomplete),
            Err(ConditionalContentError::Unknown(_))
        ));
    }
    assert!(matches!(
        write_error(tonic::Status::unavailable("lost reply")),
        ConditionalContentError::Unknown(_)
    ));
}

fn decode_failure(error: vfs_proto::ConditionalContentFailure) -> ConditionalContentError {
    match Kind::try_from(error.kind) {
        Ok(Kind::Unsupported) => ConditionalContentError::Unsupported,
        Ok(Kind::Failed) => failed(error.message),
        _ => ConditionalContentError::Unknown(error.message),
    }
}

pub(super) fn failed(message: String) -> ConditionalContentError {
    ConditionalContentError::Failed(KernelError::BackendError(message))
}

pub(super) fn validate_expected_version(
    version: Option<&[u8]>,
) -> Result<(), ConditionalContentError> {
    if version.is_some_and(<[u8]>::is_empty) {
        Err(failed(
            "expected version must be a nonempty token or absent".into(),
        ))
    } else {
        Ok(())
    }
}

pub(super) fn read_error(status: tonic::Status) -> ConditionalContentError {
    if status.code() == tonic::Code::Unimplemented {
        ConditionalContentError::Unsupported
    } else {
        failed(status.to_string())
    }
}

pub(super) fn write_error(status: tonic::Status) -> ConditionalContentError {
    if status.code() == tonic::Code::Unimplemented {
        ConditionalContentError::Unsupported
    } else {
        ConditionalContentError::Unknown(status.to_string())
    }
}
