//! A lossy link in front of a node's raft transport: the node advertises the
//! link's address, so every message other members send it crosses the link,
//! while its own messages go out directly. Bounded like every current-build
//! endpoint, so the link itself never limits a message.
//!
//! Included with `#[path]` by the binaries that use it.

#![allow(dead_code)] // each test binary uses a different subset

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nexus_raft::raft::message_bound::MAX_RAFT_MESSAGE_BYTES;
use nexus_raft::transport::proto::nexus::raft::{
    zone_transport_service_client::ZoneTransportServiceClient,
    zone_transport_service_server::{ZoneTransportService, ZoneTransportServiceServer},
    PrepareFileReaderRequest, PrepareFileReaderResponse, PrepareReplicaControlReaderRequest,
    PrepareReplicaControlReaderResponse, PrepareStorageReaderRequest, PrepareStorageReaderResponse,
    ReplicateEntriesRequest, ReplicateEntriesResponse, SnapshotChunkRequest, SnapshotChunkResponse,
    SnapshotEcStateRequest, SnapshotEcStateResponse, StepMessageRequest, StepMessageResponse,
};
use protobuf::Message as _;
use raft_proto::eraftpb::MessageType;
use tokio::sync::watch;
use tonic::transport::Channel;
use tonic::{Request, Response, Status};

/// Forward everything.
pub const PASS: u8 = 0;
/// Refuse appends and snapshot transfer calls (`Unavailable`); pass
/// heartbeats and the rest.
pub const STARVE: u8 = 1;
/// Answer every call of the next snapshot transfer "received" without
/// forwarding any, then pass.
pub const SWALLOW_NEXT_SNAPSHOT: u8 = 2;
/// Drop the first ReadIndex response for each opaque context, including
/// background probes. Only a repeated context can reach the reader.
pub const LOSE_FIRST_READ_REPLY: u8 = 3;
/// Hold the completing snapshot call while admitting earlier chunks and heartbeats.
pub const HOLD_SNAPSHOT_COMPLETION: u8 = 4;
/// Hold data-bearing log appends while admitting probes and heartbeats.
pub const HOLD_LOG_ENTRIES: u8 = 5;

/// The node's side of the network, as the other members see it.
pub struct LossyLink {
    mode: watch::Sender<u8>,
    target: ZoneTransportServiceClient<Channel>,
    /// Snapshot transfers whose completing call was forwarded.
    pub snapshots_forwarded: AtomicUsize,
    /// The raft index of the snapshot last forwarded.
    pub last_snapshot_index: AtomicU64,
    /// Snapshot transfers answered "delivered" and never forwarded.
    pub snapshots_swallowed: AtomicUsize,
    /// Snapshot transfer calls refused while starving.
    pub snapshots_refused: AtomicUsize,
    /// The largest raft message forwarded, in encoded bytes.
    pub largest_forwarded: AtomicUsize,
    dropped_read_contexts: Mutex<HashSet<Vec<u8>>>,
    pub repeated_read_replies: AtomicUsize,
}

impl LossyLink {
    pub async fn start(listen: SocketAddr, learner: &str) -> Arc<Self> {
        let target = ZoneTransportServiceClient::new(
            Channel::from_shared(format!("http://{learner}"))
                .expect("learner uri")
                .connect_lazy(),
        )
        .max_decoding_message_size(MAX_RAFT_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_RAFT_MESSAGE_BYTES);
        let link = Arc::new(Self {
            mode: watch::channel(PASS).0,
            target,
            snapshots_forwarded: AtomicUsize::new(0),
            last_snapshot_index: AtomicU64::new(0),
            snapshots_swallowed: AtomicUsize::new(0),
            snapshots_refused: AtomicUsize::new(0),
            largest_forwarded: AtomicUsize::new(0),
            dropped_read_contexts: Mutex::new(HashSet::new()),
            repeated_read_replies: AtomicUsize::new(0),
        });
        let service = ZoneTransportServiceServer::from_arc(Arc::clone(&link))
            .max_decoding_message_size(MAX_RAFT_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_RAFT_MESSAGE_BYTES);
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(service)
                .serve(listen),
        );
        link
    }

    pub fn set(&self, mode: u8) {
        self.mode.send_replace(mode);
    }

    async fn wait_while(&self, held: u8) {
        let mut changes = self.mode.subscribe();
        changes
            .wait_for(|mode| *mode != held)
            .await
            .expect("link owns sender");
    }

    async fn step(
        &self,
        request: Request<StepMessageRequest>,
    ) -> Result<Response<StepMessageResponse>, Status> {
        let message = raft_proto::eraftpb::Message::parse_from_bytes(&request.get_ref().message)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let mode = *self.mode.borrow();
        match (mode, message.get_msg_type()) {
            (HOLD_LOG_ENTRIES, MessageType::MsgAppend) if !message.entries.is_empty() => {
                self.wait_while(HOLD_LOG_ENTRIES).await;
            }
            (STARVE, MessageType::MsgAppend) => {
                return Err(Status::unavailable("lossy link: starving the learner"));
            }
            (LOSE_FIRST_READ_REPLY, MessageType::MsgReadIndexResp) => {
                let context = message.entries[0].data.to_vec();
                if self.dropped_read_contexts.lock().unwrap().insert(context) {
                    return Ok(Response::new(StepMessageResponse {
                        success: true,
                        error: None,
                        ..Default::default()
                    }));
                }
                self.repeated_read_replies.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
        self.largest_forwarded
            .fetch_max(request.get_ref().message.len(), Ordering::SeqCst);
        self.target.clone().step_message(request.into_inner()).await
    }

    async fn chunk(
        &self,
        request: Request<SnapshotChunkRequest>,
    ) -> Result<Response<SnapshotChunkResponse>, Status> {
        let call = request.get_ref();
        let completing = !call.message.is_empty();
        let mode = *self.mode.borrow();
        match mode {
            HOLD_SNAPSHOT_COMPLETION if completing => {
                self.wait_while(HOLD_SNAPSHOT_COMPLETION).await
            }
            STARVE => {
                self.snapshots_refused.fetch_add(1, Ordering::SeqCst);
                return Err(Status::unavailable("lossy link: starving the learner"));
            }
            SWALLOW_NEXT_SNAPSHOT => {
                // Delivered, as far as the sender can tell; never installed.
                if completing {
                    self.set(PASS);
                    self.snapshots_swallowed.fetch_add(1, Ordering::SeqCst);
                }
                return Ok(Response::new(SnapshotChunkResponse {
                    next_offset: call.offset + call.data.len() as u64,
                }));
            }
            _ => {}
        }
        if completing {
            self.snapshots_forwarded.fetch_add(1, Ordering::SeqCst);
            self.last_snapshot_index
                .store(call.snapshot_index, Ordering::SeqCst);
        }
        self.target
            .clone()
            .snapshot_chunk(request.into_inner())
            .await
    }
}

#[tonic::async_trait]
impl ZoneTransportService for LossyLink {
    async fn get_log_codecs(
        &self,
        request: tonic::Request<nexus_raft::transport::proto::GetLogCodecsRequest>,
    ) -> std::result::Result<
        tonic::Response<nexus_raft::transport::proto::GetLogCodecsResponse>,
        tonic::Status,
    > {
        self.target
            .clone()
            .get_log_codecs(request.into_inner())
            .await
    }

    async fn withdraw_mount(
        &self,
        request: tonic::Request<nexus_raft::transport::proto::MountWithdrawalCall>,
    ) -> std::result::Result<
        tonic::Response<nexus_raft::transport::proto::QueuedMountConfirmation>,
        tonic::Status,
    > {
        self.target
            .clone()
            .withdraw_mount(request.into_inner())
            .await
    }

    async fn get_mount_withdrawal(
        &self,
        request: tonic::Request<nexus_raft::transport::proto::MountWithdrawalCall>,
    ) -> std::result::Result<
        tonic::Response<nexus_raft::transport::proto::MountWithdrawalSelection>,
        tonic::Status,
    > {
        self.target
            .clone()
            .get_mount_withdrawal(request.into_inner())
            .await
    }

    async fn establish_mount_parent(
        &self,
        request: tonic::Request<nexus_raft::transport::proto::EstablishMountParentRequest>,
    ) -> std::result::Result<
        tonic::Response<nexus_raft::transport::proto::MountParentResult>,
        tonic::Status,
    > {
        self.target
            .clone()
            .establish_mount_parent(request.into_inner())
            .await
    }

    async fn advance_journaled_mount(
        &self,
        request: tonic::Request<nexus_raft::transport::proto::JournaledMountRequest>,
    ) -> std::result::Result<
        tonic::Response<nexus_raft::transport::proto::QueuedMountConfirmation>,
        tonic::Status,
    > {
        self.target
            .clone()
            .advance_journaled_mount(request.into_inner())
            .await
    }

    async fn resolve_mount_target(
        &self,
        request: tonic::Request<nexus_raft::transport::proto::QueuedMountTransfer>,
    ) -> std::result::Result<
        tonic::Response<nexus_raft::transport::proto::MountTargetObservation>,
        tonic::Status,
    > {
        self.target
            .clone()
            .resolve_mount_target(request.into_inner())
            .await
    }

    async fn confirm_queued_mount(
        &self,
        request: Request<nexus_raft::transport::proto::QueuedMountTransfer>,
    ) -> std::result::Result<Response<nexus_raft::transport::proto::QueuedMountConfirmation>, Status>
    {
        self.target
            .clone()
            .confirm_queued_mount(request.into_inner())
            .await
    }

    async fn apply_queued_mount(
        &self,
        request: Request<nexus_raft::transport::proto::QueuedMountTransfer>,
    ) -> std::result::Result<Response<nexus_raft::transport::proto::QueuedMountConfirmation>, Status>
    {
        self.target
            .clone()
            .apply_queued_mount(request.into_inner())
            .await
    }

    async fn apply_private_root_mount(
        &self,
        request: Request<nexus_raft::transport::proto::QueuedMountTransfer>,
    ) -> std::result::Result<Response<nexus_raft::transport::proto::QueuedMountConfirmation>, Status>
    {
        self.target
            .clone()
            .apply_private_root_mount(request.into_inner())
            .await
    }

    async fn step_message(
        &self,
        request: Request<StepMessageRequest>,
    ) -> Result<Response<StepMessageResponse>, Status> {
        self.step(request).await
    }

    async fn step_storage_v1(
        &self,
        request: Request<StepMessageRequest>,
    ) -> Result<Response<StepMessageResponse>, Status> {
        self.target
            .clone()
            .step_storage_v1(request.into_inner())
            .await
    }

    async fn step_replica_control_v1(
        &self,
        request: Request<StepMessageRequest>,
    ) -> Result<Response<StepMessageResponse>, Status> {
        self.target
            .clone()
            .step_replica_control_v1(request.into_inner())
            .await
    }

    async fn prepare_local_storage_reader(
        &self,
        request: Request<PrepareStorageReaderRequest>,
    ) -> Result<Response<PrepareStorageReaderResponse>, Status> {
        self.target
            .clone()
            .prepare_local_storage_reader(request.into_inner())
            .await
    }

    async fn prepare_storage_reader(
        &self,
        request: Request<PrepareStorageReaderRequest>,
    ) -> Result<Response<PrepareStorageReaderResponse>, Status> {
        self.target
            .clone()
            .prepare_storage_reader(request.into_inner())
            .await
    }

    async fn prepare_file_reader_v7(
        &self,
        request: Request<PrepareFileReaderRequest>,
    ) -> Result<Response<PrepareFileReaderResponse>, Status> {
        self.target
            .clone()
            .prepare_file_reader_v7(request.into_inner())
            .await
    }

    async fn prepare_replica_control_reader_v1(
        &self,
        request: Request<PrepareReplicaControlReaderRequest>,
    ) -> Result<Response<PrepareReplicaControlReaderResponse>, Status> {
        self.target
            .clone()
            .prepare_replica_control_reader_v1(request.into_inner())
            .await
    }

    async fn snapshot_chunk(
        &self,
        request: Request<SnapshotChunkRequest>,
    ) -> Result<Response<SnapshotChunkResponse>, Status> {
        self.chunk(request).await
    }

    async fn replicate_entries(
        &self,
        request: Request<ReplicateEntriesRequest>,
    ) -> Result<Response<ReplicateEntriesResponse>, Status> {
        self.target
            .clone()
            .replicate_entries(request.into_inner())
            .await
    }

    async fn snapshot_ec_state(
        &self,
        request: Request<SnapshotEcStateRequest>,
    ) -> Result<Response<SnapshotEcStateResponse>, Status> {
        self.target
            .clone()
            .snapshot_ec_state(request.into_inner())
            .await
    }
}
