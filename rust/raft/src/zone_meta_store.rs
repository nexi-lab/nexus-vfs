//! Kernel ``MetaStore`` impl backed by a Raft ``ZoneConsensus``.
//!
//! Federation mounts install a ``ZoneMetaStore`` on the kernel's per-mount
//! metastore slot so a route selected through the mount hits the zone's
//! Raft state machine on cold-dcache lookups. Writes go through
//! ``propose`` (Raft consensus); reads hit the local state machine
//! directly.
//!
//! ## What a replica reports
//!
//! A write returns ``Ok`` only once THIS replica has applied it
//! (``ZoneConsensus::propose``); a write that committed but is not applied
//! here in time fails with the replica's lag rather than reporting a success
//! no read on this node would confirm. A metadata read waits for every write
//! this node submitted to be applied here, and otherwise reports the lag
//! instead of a stale answer (``ZoneConsensus::own_writes_visible``). Stream
//! reads are exempt: an offset this replica has not applied yet reads as
//! not-yet-written, which a stream reader already waits on.
//!
//! ## Write consistency
//!
//! ``put`` / ``delete`` / CAS / ``append_stream_entry`` all go through
//! ``ZoneConsensus::propose`` (SC — Raft consensus, majority ACK): linearizable
//! and needs no conflict resolution. ``append_stream_entry`` is SC by design —
//! a DT_STREAM is an ordered log, so its offsets need a single serialization
//! point; EC cannot give a total order leaderless.
//!
//! The EC (eventually-consistent) plane is a per-call opt-in for *metadata
//! registers* only: ``zone_handle.rs::set_metadata`` / ``delete_metadata`` take
//! a ``Consistency`` and route ``Ec`` through ``propose_ec_local`` (WAL-first
//! local apply + async drain-to-peers, LWW convergence). A register is a
//! mutable last-writer-wins value (presence / status / a pointer) that
//! converges without ordering; use it when a write must succeed even with no
//! raft quorum reachable. Ordered logs (streams) never use it.
//!
//! ### EC-drain substrate is hardened (do not re-disable)
//!
//! An earlier attempt to route ``put`` through ``propose_ec_local`` (PR #61)
//! broke ``Federation E2E (Docker)`` because the EC drain had real
//! correctness/liveness defects (compaction deleting entries a lagging peer
//! still needed; no snapshot catch-up; head-of-line stalls; a watermark that
//! over-reported durability). Those are now FIXED in the EC-drain hardening
//! (nexi-lab/nexus-vfs #161 — compaction floor, anti-entropy `SnapshotEcState`,
//! skip-loud bad entries, and an honest `is_committed`), so ``Ec`` is a sound
//! choice for the workloads that need it. ``put``/``delete`` stay SC by
//! default only because the file-metadata hot path wants linearizable
//! single-writer semantics, not because the AP plane is unsafe.
//!
//! ``ZoneMetaStore`` owns the full↔zone-relative path translation.
//! The trait boundary always sees full global paths; the state
//! machine always sees zone-relative keys. This keeps
//! ``FileMetadata.path`` consistent with callers' worldview while
//! preserving the crosslink invariant (a zone mounted at multiple
//! global paths stores one authoritative copy per zone-relative key).
//!
//! Field fidelity note: the kernel ``FileMetadata`` struct tracks a
//! subset of the proto fields (path/size/content_id/gen/version/entry_type/
//! zone_id/mime_type/owner_id). Missing fields (``ttl_seconds`` and the
//! ``created_at``/``modified_at`` ISO-8601
//! strings — distinct from the ``created_at_ms``/``modified_at_ms``
//! epoch fields already tracked) still round-trip through Python-side
//! writes fine but are defaulted on kernel-only writes. Widening the
//! kernel struct is tracked by #18.

use std::sync::Arc;

use crate::prelude::{
    AppliedEntry, Command, CommandResult, FullStateMachine, RaftError, ZoneConsensus,
};
use crate::transport::proto::nexus::core::FileMetadata as ProtoFileMetadata;
use contracts::VFS_ROOT;
use lib::rt::block_on_via as bridge_block_on;
use prost::Message;

mod cache;
mod native;
mod views;
pub(crate) use views::ResidentMountDeclarations;
mod conditional;
pub(crate) mod files;
mod protected;
mod record_guard;
use cache::MetadataCache;

fn require_metadata_success(
    result: &CommandResult,
    operation: impl std::fmt::Display,
) -> Result<(), MetaStoreError> {
    match result {
        CommandResult::Success => Ok(()),
        CommandResult::Error(error) => Err(MetaStoreError::IOError(format!(
            "{operation} rejected: {error}"
        ))),
        // The entry committed, and this answer does not say what it did.
        _ => Err(MetaStoreError::OutcomeUnknown(format!(
            "{operation}: unexpected apply result"
        ))),
    }
}

use kernel::meta_store::{
    FileMetadata as KernelFileMetadata, MetaStore, MetaStoreError, StreamAppend, StreamRequest,
    StreamSegment,
};

/// ``kernel::MetaStore`` impl backed by a single ``ZoneConsensus``.
///
/// The ``mount_point`` field is the VFS-global prefix this zone is
/// exposed under (e.g. ``/corp``). It is used to translate between
/// caller-facing full paths and state-machine zone-relative keys —
/// never surfaced through the trait API.
///
/// ``coherence_id`` is a stable integer identity of the underlying
/// state machine (``ZoneConsensus::coherence_id``). Every crosslink
/// mount of the same zone has a different ``mount_point`` but shares
/// the SAME ``coherence_id``, which is how
/// ``VFSRouter::mount_points_for_coherence_key`` fans out apply-side
/// dcache invalidation across all surfaces of the zone.
pub struct ZoneMetaStore {
    binding: ZoneBinding,
    runtime: tokio::runtime::Handle,
    mount_point: String,
    /// Which subtree OF THE TARGET ZONE this mount exposes; `"/"` for the whole
    /// zone, which is the default and what a single-mount zone always wants.
    ///
    /// Declared rather than derived from `mount_point`, and that distinction is
    /// the point: deriving it would make the same zone disagree about its own
    /// keys when two nodes mount it at different local paths, which `join
    /// <peer>:/<zone> <local-path>` lets an operator do.
    target_subtree: String,
    /// Within this fixed subtree the mount-relative suffix uniquely identifies
    /// a stored key. Cache hits can borrow it directly from the caller's path.
    cache: Arc<MetadataCache>,
    cache_subscription: std::sync::OnceLock<Option<crate::raft::ApplySubscription>>,
    metadata_image: std::sync::OnceLock<Arc<std::sync::atomic::AtomicU64>>,
}

/// Both paths are relative to the zone root or to the same cached subtree.
fn subtree_suffix<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if root.is_empty() {
        Some(path)
    } else if path == root {
        Some("")
    } else {
        path.strip_prefix(root)?.strip_prefix('/')
    }
}

/// Register the apply-side cache invalidator for one zone metastore.
///
/// The reader and the apply callback address the same subtree-relative row.
/// The callback holds a weak reference so an in-flight apply can finish when
/// the mount's subscription drops.
fn register_cache_invalidator(
    node: &ZoneConsensus<FullStateMachine>,
    cache: &Arc<MetadataCache>,
    target_subtree: &str,
) -> Option<crate::raft::ApplySubscription> {
    let cache_for_cb = Arc::downgrade(cache);
    let subtree = target_subtree.trim_start_matches('/').to_owned();
    node.subscribe_apply_observer(move |entry: &AppliedEntry| {
        let Some(cache_for_cb) = cache_for_cb.upgrade() else {
            return;
        };
        if let Command::RenameMetadata {
            old_key, new_key, ..
        }
        | Command::FileVersion(crate::raft::file_versions::Operation::Rename {
            from: old_key,
            to: new_key,
            ..
        }) = entry.command
        {
            // Moving an ancestor changes every row in the view. Moving a
            // descendant changes only that suffix and its children.
            let ranges = [old_key, new_key].map(|key| {
                let changed = key.trim_start_matches('/');
                subtree_suffix(changed, &subtree)
                    .or_else(|| subtree_suffix(&subtree, changed).map(|_| ""))
            });
            if ranges.iter().any(Option::is_some) {
                cache_for_cb.invalidate_where(|key| {
                    ranges
                        .iter()
                        .flatten()
                        .any(|root| subtree_suffix(key, root).is_some())
                });
            }
            return;
        }
        let zone_key = match entry.command {
            Command::ParentMount(_) => {
                let CommandResult::ParentMount(outcome) = entry.result else {
                    return;
                };
                let Some((key, _)) = outcome.applied_row() else {
                    return;
                };
                key
            }
            Command::FileVersion(operation) => match operation.metadata_key() {
                Some(key) => key,
                None => return,
            },
            Command::SetMetadata { key, .. }
            | Command::CreateMetadata { key, .. }
            | Command::CasSetMetadata { key, .. }
            | Command::DeleteMetadata { key }
            | Command::WriteVersionedMetadata { key, .. }
            | Command::AdoptProtectedMetadata { key, .. }
            | Command::BindRecordGuard { key, .. }
            | Command::RetireRecordGuard { key, .. }
            | Command::GuardedRecord {
                mutation: crate::raft::GuardedRecordMutation::ReplaceMetadata { key, .. },
                ..
            } => key.as_str(),
            _ => return,
        };
        if let Some(key) = subtree_suffix(zone_key.trim_start_matches('/'), &subtree) {
            cache_for_cb.invalidate(key);
        }
    })
}

/// How a [`ZoneMetaStore`] reaches its zone's consensus handle.
///
/// A federation mount is a ROUTE; a route does not need the target zone's
/// runtime until traffic actually flows through it.  Binding eagerly would
/// materialize every mounted zone the moment its mount is wired — with one
/// zone per tenant, that is every tenant on every boot — so a mount installed
/// from a DT_MOUNT entry binds `Deferred` and resolves on its first operation.
/// Callers that already hold a handle (the credential store, the root zone)
/// bind `Ready` and never take the resolve path.
enum ZoneBinding {
    /// Already materialized.
    Ready(Arc<ZoneConsensus<FullStateMachine>>),
    Resident(std::sync::Weak<views::MountedViews>),
    /// Resolve through the registry on first use — which materializes the
    /// zone if this is its first access since boot.
    Deferred {
        registry: Arc<crate::raft::ZoneRaftRegistry>,
        zone_id: String,
        resolved: std::sync::OnceLock<Arc<ZoneConsensus<FullStateMachine>>>,
    },
}

impl ZoneMetaStore {
    fn append_frame(
        &self,
        stream_prefix: &str,
        data: &[u8],
        request: Option<StreamRequest>,
    ) -> Result<StreamAppend, MetaStoreError> {
        // Stream entries skip the zone-key translation `put` does for
        // FileMetadata — `stream_prefix` is the full WAL identity prefix
        // (`__wal_stream__/<id>/` or `__wal_pipe__/<id>/`) and the side-table is
        // zone-scoped at the raft state-machine layer (this `ZoneMetaStore` is
        // bound to a single zone via `node`).
        //
        // Always proposed through raft (strong consistency): a DT_STREAM is an
        // ordered log, so its offsets need a single serialization point — the
        // state machine assigns the offset at apply and returns it here. The EC
        // plane is for LWW metadata registers (`zone_handle::set_metadata`),
        // never streams.
        let prefix = stream_prefix.to_string();
        let data = data.to_vec();
        let cmd = match request {
            None => Command::AppendStreamEntry {
                stream_prefix: prefix,
                data,
            },
            Some(StreamRequest {
                digest,
                observed_tail: Some(observed_tail),
            }) => Command::AppendStreamTicket {
                stream_prefix: prefix,
                request: digest,
                observed_tail,
                data,
            },
            Some(StreamRequest { digest, .. }) => Command::AppendStreamOnce {
                stream_prefix: prefix,
                request: digest,
                data,
            },
        };
        let result = match bridge_block_on(&self.runtime, self.node()?.propose(cmd)) {
            Ok(result) => result,
            // Committed at its offset. A stream reader on this replica reads
            // an offset it has not applied yet as not-yet-written and waits,
            // so the lag needs no error — and an error here would read as a
            // refusal and append the entry twice on retry.
            Err(RaftError::CommittedNotVisible { result, .. }) => *result,
            Err(error) => {
                return Err(proposal_error(
                    format_args!("ZoneMetaStore.append_stream_entry({stream_prefix})"),
                    &error,
                ))
            }
        };
        match result {
            CommandResult::StreamReceiptExpired => Err(MetaStoreError::StreamReceiptExpired),
            CommandResult::StreamReplay(offset) if request.is_some() => Ok(StreamAppend {
                offset,
                replayed: true,
            }),
            CommandResult::Error(reason) if request.is_some() => {
                Err(MetaStoreError::NotCommitted(reason))
            }
            other => append_offset(stream_prefix, other).map(StreamAppend::fresh),
        }
    }

    fn selects_file_publication(
        &self,
        node: &ZoneConsensus<FullStateMachine>,
    ) -> Result<bool, MetaStoreError> {
        if !node.file_reader_prepared() {
            return Ok(false);
        }
        let active = bridge_block_on(
            &self.runtime,
            node.with_state_machine(|sm| sm.raft_publication_active()),
        )
        .map_err(|e| MetaStoreError::Unavailable(e.to_string()))?;
        if !active {
            let observed = bridge_block_on(&self.runtime, async {
                tokio::time::timeout(
                    crate::raft::REPLICA_READ_BUDGET,
                    node.read_linearizable(|sm| sm.raft_publication_active()),
                )
                .await
            })
            .map_err(|_| read_barrier_timeout("file publication read barrier timed out"))?
            .map_err(|e| MetaStoreError::Unavailable(e.to_string()))?
            .map_err(|e| MetaStoreError::IOError(e.to_string()))?;
            if !observed {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Construct from a running ``ZoneConsensus`` + its tokio runtime
    /// + the VFS mount point this zone surfaces under.
    ///
    /// ``mount_point`` is mandatory: every caller is a VFS mount.
    /// The value should be the canonical form
    /// (e.g. ``"/corp"``, ``"/"`` for the root zone) — the key of the mount
    /// whose route carries this store.
    ///
    /// Self-registers an apply-side invalidator on ``node`` so the
    /// internal cache stays coherent with raft commits — see the
    /// ``cache`` field docstring for the full coherence story.
    pub fn new(
        node: ZoneConsensus<FullStateMachine>,
        runtime: tokio::runtime::Handle,
        mount_point: String,
    ) -> Self {
        Self::new_with_subtree(node, runtime, mount_point, VFS_ROOT.to_string())
    }

    /// Like [`Self::new`], but exposing only `target_subtree` of the zone.
    ///
    /// Separate constructor rather than a fourth argument on `new`: the callers
    /// that hold a zone handle directly (the credential store, the ReBAC store,
    /// the root zone) each surface a WHOLE zone, and saying `"/"` at four call
    /// sites would be four chances to say something else. Only federation-mount
    /// wiring, which is where one zone can back several mounts, needs this.
    pub fn new_with_subtree(
        node: ZoneConsensus<FullStateMachine>,
        runtime: tokio::runtime::Handle,
        mount_point: String,
        target_subtree: String,
    ) -> Self {
        let node = Arc::new(node);
        Self::bound(
            &node,
            ZoneBinding::Ready(node.clone()),
            runtime,
            mount_point,
            target_subtree,
        )
    }

    fn bound(
        node: &ZoneConsensus<FullStateMachine>,
        binding: ZoneBinding,
        runtime: tokio::runtime::Handle,
        mount_point: String,
        target_subtree: String,
    ) -> Self {
        let cache = Arc::new(MetadataCache::default());
        let subscription = register_cache_invalidator(node, &cache, &target_subtree);
        Self {
            binding,
            runtime,
            mount_point,
            target_subtree,
            cache,
            cache_subscription: std::sync::OnceLock::from(subscription),
            metadata_image: Default::default(),
        }
    }

    /// Like [`Self::new_arc`], but bound to a zone id instead of a live
    /// handle: the zone is looked up — and materialized, if this is its first
    /// access since boot — on the first operation that actually needs it.
    ///
    /// This is what federation-mount wiring installs. Wiring a mount is
    /// cheap and happens for every DT_MOUNT entry a zone holds; paying a raft
    /// group's open cost per wired mount would put every mounted zone back on
    /// the boot path, which is exactly what on-demand materialization exists
    /// to avoid.
    /// `target_subtree` is the subtree OF `zone_id` this mount exposes — `"/"`
    /// for the whole zone. Federation wiring is the one caller that can mount
    /// the same zone more than once, so it is the one that must say.
    pub fn deferred_arc(
        registry: Arc<crate::raft::ZoneRaftRegistry>,
        zone_id: &str,
        runtime: tokio::runtime::Handle,
        mount_point: String,
        target_subtree: String,
    ) -> Arc<dyn MetaStore> {
        Self::deferred_store(registry, zone_id, runtime, mount_point, target_subtree)
    }

    pub(crate) fn deferred_store(
        registry: Arc<crate::raft::ZoneRaftRegistry>,
        zone_id: &str,
        runtime: tokio::runtime::Handle,
        mount_point: String,
        target_subtree: String,
    ) -> Arc<Self> {
        Arc::new(Self {
            binding: ZoneBinding::Deferred {
                registry,
                zone_id: zone_id.to_string(),
                resolved: std::sync::OnceLock::new(),
            },
            runtime,
            mount_point,
            target_subtree,
            cache: Arc::new(MetadataCache::default()),
            cache_subscription: std::sync::OnceLock::new(),
            metadata_image: Default::default(),
        })
    }

    /// The zone's consensus handle, resolving a deferred binding on first use.
    ///
    /// Resolution registers the cache invalidator at the same moment, so the
    /// coherence contract is identical either way: a metastore that can serve
    /// a read is a metastore whose cache raft can evict. An unresolvable zone
    /// is an I/O error rather than a silent empty read — the mount points at a
    /// zone this node cannot open.
    fn node(&self) -> Result<Arc<ZoneConsensus<FullStateMachine>>, MetaStoreError> {
        match &self.binding {
            ZoneBinding::Ready(node) => Ok(node.clone()),
            ZoneBinding::Resident(zone) => Ok(views::MountedViews::acquire(zone)?.node.clone()),
            ZoneBinding::Deferred {
                registry,
                zone_id,
                resolved,
            } => {
                if resolved.get().is_none() {
                    let node = registry
                        .try_get_node(zone_id)
                        .map_err(|_| {
                            MetaStoreError::Unavailable(format!(
                                "zone '{zone_id}' is unavailable on this node"
                            ))
                        })?
                        .ok_or_else(|| {
                            MetaStoreError::IOError(format!(
                                "ZoneMetaStore: zone '{zone_id}' is not available on this node"
                            ))
                        })?;
                    let _ = resolved.set(Arc::new(node));
                }
                let node = resolved.get().ok_or_else(|| {
                    MetaStoreError::IOError(format!(
                        "ZoneMetaStore: zone '{zone_id}' resolve raced to nothing"
                    ))
                })?;
                self.cache_subscription.get_or_init(|| {
                    register_cache_invalidator(node, &self.cache, &self.target_subtree)
                });
                Ok(node.clone())
            }
        }
    }

    /// Return an ``Arc<dyn MetaStore>`` ready to install into a
    /// kernel mount entry.
    pub fn new_arc(
        node: ZoneConsensus<FullStateMachine>,
        runtime: tokio::runtime::Handle,
        mount_point: String,
    ) -> Arc<dyn MetaStore> {
        Arc::new(Self::new(node, runtime, mount_point))
    }

    /// Full caller-facing path → zone-relative state-machine key.
    ///
    /// Delegates to [`compose_zone_key`], which is the SSOT for the mapping and
    /// is what the tests exercise — a second implementation here would let the
    /// tests pass while the real path did something else.
    fn to_zone_key(&self, full_path: &str) -> String {
        compose_zone_key(&self.mount_point, &self.target_subtree, full_path)
    }

    /// Zone-relative state-machine key → full caller-facing path.
    fn to_global_path(&self, zone_key: &str) -> String {
        // A key outside this mount's subtree is not this mount's to describe.
        // Falling back to the mount point would hand the caller a path that
        // resolves to a DIFFERENT object, so the key is returned unchanged and
        // simply fails to match anything this store caches.
        project_zone_key(&self.mount_point, &self.target_subtree, zone_key)
            .unwrap_or_else(|| zone_key.to_string())
    }

    fn image_clock(&self, node: &ZoneConsensus<FullStateMachine>) -> &std::sync::atomic::AtomicU64 {
        self.metadata_image.get_or_init(|| {
            bridge_block_on(
                &self.runtime,
                node.with_state_machine(FullStateMachine::metadata_image_clock),
            )
        })
    }

    fn read_metadata_image(&self, path: &str) -> Result<Option<Vec<u8>>, MetaStoreError> {
        let key = self.to_zone_key(path);
        bridge_block_on(
            &self.runtime,
            self.node()?
                .with_state_machine(move |state: &FullStateMachine| state.get_metadata(&key)),
        )
        .map_err(|error| MetaStoreError::IOError(format!("ZoneMetaStore.get({path}): {error}")))
    }

    fn decode_listing(
        &self,
        entries: Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<KernelFileMetadata>, MetaStoreError> {
        entries
            .into_iter()
            .map(|(_, bytes)| self.decode_metadata(&bytes))
            .collect()
    }

    fn decode_metadata(&self, bytes: &[u8]) -> Result<KernelFileMetadata, MetaStoreError> {
        let mut metadata = proto_to_kernel(bytes)?;
        metadata.path = self.to_global_path(&metadata.path);
        Ok(metadata)
    }

    /// Read-your-writes for a metadata read on this replica: every write this
    /// node submitted must be applied here first, or the read reports the
    /// replica's lag. Two atomic loads when it already is.
    fn own_writes_visible(
        &self,
        operation: &str,
        path: &str,
    ) -> Result<Arc<ZoneConsensus<FullStateMachine>>, MetaStoreError> {
        let node = self.node()?;
        if node.own_writes_applied() {
            return Ok(node);
        }
        bridge_block_on(&self.runtime, node.own_writes_visible())
            .map(|()| node)
            .map_err(|e| {
                metadata_error(
                    &e,
                    format!("ZoneMetaStore.{operation}({path}): {e}"),
                    MetaStoreError::Unavailable,
                )
            })
    }
}

/// A wire/proto `target_subtree` as the domain value: empty means the whole
/// zone.
///
/// One function because four places decode that field — the metadata proto, the
/// DT_MOUNT scan, the mount apply event, and `DiscoverZones` — and "empty means
/// `/`" written four times is four chances to write something else. An empty
/// value is what a record or a peer predating subtrees sends, and what every
/// non-DT_MOUNT entry carries.
pub(crate) fn subtree_or_whole_zone(raw: &str) -> &str {
    if raw.is_empty() {
        VFS_ROOT
    } else {
        raw
    }
}

/// Full caller-facing path → the zone key a mount at `mount_point` exposing
/// `target_subtree` of its zone stores it under.
///
/// SSOT for the mapping, and the function `to_zone_key` calls — a second
/// implementation inside the method would let these tests pass while the real
/// path did something else.
///
/// A non-root subtree is what lets ONE zone back SEVERAL mounts without them
/// aliasing. Stripping the mount prefix and re-anchoring at `/` is correct for a
/// single mount and makes N mounts of one zone indistinguishable —
/// `/agents/win-ai` and `/conversations/win-ai` both became zone key
/// `/win-ai`, so three top-level namespaces collapsed into one tree with three
/// names (`readdir /agents` answered with conversation ids and session ids).
/// Declaring the subtree keeps them disjoint BY DECLARATION rather than by
/// accident of the local mount path, so a zone mounted at a different local
/// path on another node still agrees about its keys.
///
/// ONE allocation. Stripping to a mount-relative path and then joining the
/// subtree onto it allocates twice per metadata operation, and a non-root
/// subtree is exactly the three replicated A2A prefixes — the hot path.
///
/// A path that does not sit under `mount_point` is a caller bug, caught by the
/// `debug_assert!` in `mount_relative_path`; release mode degrades rather than panics.
pub(crate) fn compose_zone_key(mount_point: &str, target_subtree: &str, full_path: &str) -> String {
    // Delegates, rather than implementing. The kernel router derives a mount's
    // CONTENT address from the same rule, and the two have to agree — they did
    // not, because this function was a near-copy and only the copy learned
    // about subtrees, so metadata keys became disjoint while the content kept
    // colliding (nexi-lab/nexus-vfs#361). One definition, two consumers.
    //
    // The leading slash is this store's own key convention, not part of the
    // rule: `zone_relative_path` answers "where inside the zone", and a
    // metastore key spells that absolutely.
    let relative =
        kernel::core::vfs_router::zone_relative_path(full_path, mount_point, Some(target_subtree));
    if relative.is_empty() {
        VFS_ROOT.to_string()
    } else {
        format!("/{relative}")
    }
}

use kernel::core::vfs_router::mount_relative_path;
pub(crate) use kernel::core::vfs_router::project_zone_key;

use crate::metadata_time::{format_timestamp_ms, parse_timestamp_ms};

pub(crate) fn proto_to_kernel(bytes: &[u8]) -> Result<KernelFileMetadata, MetaStoreError> {
    let proto = ProtoFileMetadata::decode(bytes)
        .map_err(|e| MetaStoreError::IOError(format!("FileMetadata proto decode: {e}")))?;
    Ok(KernelFileMetadata {
        path: proto.path,
        size: proto.size as u64,
        content_id: if proto.content_id.is_empty() {
            None
        } else {
            Some(proto.content_id)
        },
        gen: proto.gen,
        version: proto.version as u32,
        entry_type: proto.entry_type as u8,
        zone_id: if proto.zone_id.is_empty() {
            None
        } else {
            Some(proto.zone_id)
        },
        mime_type: if proto.mime_type.is_empty() {
            None
        } else {
            Some(proto.mime_type)
        },
        created_at_ms: parse_timestamp_ms(&proto.created_at),
        modified_at_ms: parse_timestamp_ms(&proto.modified_at),
        // The durable DT_MOUNT wiring path: this is the decoder a mount is
        // re-wired from on restart, so dropping the subtree here is what would
        // make a founder correct on its first boot and aliasing on its next.
        // `None`, not `Some("/")`: on the kernel struct the Option carries
        // "is this field meaningful at all", and a non-DT_MOUNT entry has no
        // subtree. Collapsing the two would make this decode non-round-tripping
        // and tell a caller that every file is a whole-zone mount.
        target_subtree: if proto.target_subtree.is_empty() {
            None
        } else {
            Some(proto.target_subtree)
        },
        last_writer_address: if proto.last_writer_address.is_empty() {
            None
        } else {
            Some(proto.last_writer_address)
        },
        target_zone_id: if proto.target_zone_id.is_empty() {
            None
        } else {
            Some(proto.target_zone_id)
        },
        link_target: if proto.link_target.is_empty() {
            None
        } else {
            Some(proto.link_target)
        },
        owner_id: if proto.owner_id.is_empty() {
            None
        } else {
            Some(proto.owner_id)
        },
    })
}

pub(crate) fn kernel_to_proto(meta: &KernelFileMetadata) -> Result<Vec<u8>, MetaStoreError> {
    // Destructured EXHAUSTIVELY, with no `..`, so a field added to
    // `FileMetadata` is a compile error here rather than a value this encoder
    // silently drops. `FileMetadata` is encoded three ways in this repo and
    // nothing generates them from one schema (nexi-lab/nexus-vfs#371), so the
    // compiler is the only thing that can insist all three stay complete.
    let KernelFileMetadata {
        path,
        size,
        content_id,
        gen,
        version,
        entry_type,
        zone_id,
        mime_type,
        created_at_ms,
        modified_at_ms,
        last_writer_address,
        target_zone_id,
        target_subtree,
        link_target,
        owner_id,
    } = meta;
    let proto = ProtoFileMetadata {
        created_at: format_timestamp_ms(*created_at_ms)
            .map_err(|e| MetaStoreError::IOError(format!("file creation time: {e}")))?,
        modified_at: format_timestamp_ms(*modified_at_ms)
            .map_err(|e| MetaStoreError::IOError(format!("file modification time: {e}")))?,
        path: path.clone(),
        size: *size as i64,
        content_id: content_id.clone().unwrap_or_default(),
        gen: *gen,
        version: *version as i32,
        entry_type: *entry_type as i32,
        zone_id: zone_id.clone().unwrap_or_default(),
        mime_type: mime_type.clone().unwrap_or_default(),
        last_writer_address: last_writer_address.clone().unwrap_or_default(),
        // For DT_MOUNT entries this carries the cross-zone routing
        // pointer that federation's `mount_apply_cb` reads on every
        // replicated SetMetadata to wire the mount on followers.
        // Empty for non-DT_MOUNT entries.
        target_zone_id: target_zone_id.clone().unwrap_or_default(),
        // Which subtree of that zone the mount exposes; empty means the whole
        // zone, which is what a non-DT_MOUNT entry and a pre-subtree mount
        // both mean.
        target_subtree: target_subtree.clone().unwrap_or_default(),
        // For DT_LINK entries this carries the link target path the
        // try_route() one-hop resolver follows. Empty for non-DT_LINK entries.
        link_target: link_target.clone().unwrap_or_default(),
        owner_id: owner_id.clone().unwrap_or_default(),
        ..Default::default()
    };
    Ok(proto.encode_to_vec())
}

impl ZoneMetaStore {
    fn resolve_stats<T: From<kernel::abc::meta_store::StatLookup> + Send>(
        &self,
        paths: &[&str],
        missing: impl Fn(&ZoneConsensus<FullStateMachine>, &FullStateMachine, &str) -> crate::raft::Result<T>
            + Send
            + Sync,
    ) -> Result<Vec<T>, MetaStoreError> {
        use kernel::abc::meta_store::StatLookup;
        let keys: Vec<_> = paths.iter().map(|path| self.to_zone_key(path)).collect();
        let node = self.node()?;
        let read = node.read_linearizable(|state| {
            keys.iter()
                .map(|key| {
                    let storage_error =
                        |e: crate::raft::RaftError| MetaStoreError::IOError(e.to_string());
                    if let Some(bytes) = state.get_metadata(key).map_err(storage_error)? {
                        return self
                            .decode_metadata(&bytes)
                            .map(Box::new)
                            .map(StatLookup::Entry)
                            .map(T::from);
                    }
                    if state.has_metadata_children(key).map_err(storage_error)? {
                        return Ok(T::from(StatLookup::Directory));
                    }
                    missing(&node, state, key).map_err(storage_error)
                })
                .collect()
        });
        bridge_block_on(&self.runtime, async {
            tokio::time::timeout(crate::raft::REPLICA_READ_BUDGET, read).await
        })
        .map_err(|_| read_barrier_timeout("zone Stat read barrier timed out"))?
        .map_err(|e| MetaStoreError::Unavailable(format!("zone Stat read barrier: {e}")))?
    }
}

impl MetaStore for ZoneMetaStore {
    fn native_read_sources(
        &self,
        path: &str,
        lookup: kernel::abc::meta_store::NativeLookup,
    ) -> Result<Option<kernel::abc::meta_store::NativeReadSources>, MetaStoreError> {
        native::read_sources(self, path, lookup)
    }

    fn native_mount_registration(
        self: Arc<Self>,
        path: &str,
    ) -> Option<Box<dyn kernel::abc::meta_store::NativeMountRegistration>> {
        Some(Box::new(native::Registration::new(self, path)))
    }

    fn as_guarded_records(&self) -> Option<&dyn kernel::meta_store::GuardedRecords> {
        self.conditional_metadata().map(|_| self as _)
    }

    fn as_record_protection(&self) -> Option<&dyn kernel::meta_store::RecordProtection> {
        self.conditional_metadata().map(|_| self as _)
    }

    fn as_conditional_metadata(&self) -> Option<&dyn kernel::meta_store::ConditionalMetadata> {
        self.conditional_metadata()
    }

    fn get(&self, path: &str) -> Result<Option<KernelFileMetadata>, MetaStoreError> {
        // Before the cache: a row cached before this node's own write may
        // still be there until the replica applies the write and evicts it.
        let node = self.own_writes_visible("get", path)?;
        let image = self.image_clock(&node);
        let suffix = mount_relative_path(path, &self.mount_point);
        self.cache.get_or_load(suffix, image, || {
            self.read_metadata_image(path)?
                .as_deref()
                .map(|bytes| self.decode_metadata(bytes))
                .transpose()
        })
    }

    fn set_file_attributes(
        &self,
        mut defaults: KernelFileMetadata,
        update: &kernel::abc::meta_store::FileAttributeUpdate,
    ) -> Result<Option<u8>, MetaStoreError> {
        let node = self.node()?;
        if !self.selects_file_publication(&node)? {
            return update.apply_to_store(self, defaults);
        }
        let key = self.to_zone_key(&defaults.path);
        defaults.path = key.clone();
        use crate::raft::file_versions::{journal::Change, FileAttributePatch, Operation};
        let op = Operation::SetAttributes(
            FileAttributePatch {
                key,
                defaults: kernel_to_proto(&defaults)?,
                update: update.clone(),
            },
            Change::proposed(None),
        );
        files::receipts::namespace(
            "file attributes",
            bridge_block_on(&self.runtime, node.propose(Command::FileVersion(op))),
            files::receipts::decode,
            |_| true,
        )
    }

    fn get_batch(
        &self,
        paths: &[String],
    ) -> Result<Vec<Option<KernelFileMetadata>>, MetaStoreError> {
        match paths {
            [] => return Ok(Vec::new()),
            [path] => return self.get(path).map(|row| vec![row]),
            _ => {}
        }
        let node = self.own_writes_visible("get_batch", &paths[0])?;
        let suffixes = paths
            .iter()
            .map(|path| mount_relative_path(path, &self.mount_point));
        self.cache
            .get_batch_or_load(suffixes, self.image_clock(&node), || {
                let keys = paths
                    .iter()
                    .map(|path| self.to_zone_key(path))
                    .collect::<Vec<_>>();
                let rows = bridge_block_on(
                    &self.runtime,
                    node.with_state_machine(|state| state.metadata_values(&keys)),
                )
                .map_err(|e| MetaStoreError::IOError(format!("ZoneMetaStore.get_batch: {e}")))?;
                rows.iter()
                    .map(|row| {
                        row.as_deref()
                            .map(|bytes| self.decode_metadata(bytes))
                            .transpose()
                    })
                    .collect()
            })
    }

    fn put(&self, path: &str, mut metadata: KernelFileMetadata) -> Result<(), MetaStoreError> {
        let zone_key = self.to_zone_key(path);
        // Rewrite the proto's path field to match the stored key so
        // later reads (which translate back to full) produce a
        // self-consistent record. Without this a crosslink read that
        // travels through a different mount point would see the
        // originating mount's global path, not its own.
        metadata.path = zone_key.clone();
        let cmd = Command::SetMetadata {
            key: zone_key,
            value: kernel_to_proto(&metadata)?,
        };
        let result = bridge_block_on(&self.runtime, self.node()?.propose(cmd))
            .map_err(|e| proposal_error(format_args!("ZoneMetaStore.put({path})"), &e))?;
        require_metadata_success(&result, format_args!("ZoneMetaStore.put({path})"))
    }

    fn delete(&self, path: &str) -> Result<bool, MetaStoreError> {
        // Invalidate cache pre-propose (race-safe).
        let zone_key = self.to_zone_key(path);
        self.cache
            .invalidate(mount_relative_path(path, &self.mount_point));
        let cmd = Command::DeleteMetadata { key: zone_key };
        let result = bridge_block_on(&self.runtime, self.node()?.propose(cmd))
            .map_err(|e| proposal_error(format_args!("ZoneMetaStore.delete({path})"), &e))?;
        require_metadata_success(&result, format_args!("ZoneMetaStore.delete({path})"))?;
        Ok(true)
    }

    fn rename_path(
        &self,
        old_path: &str,
        new_path: &str,
        is_pas: bool,
    ) -> Result<(), MetaStoreError> {
        let node = self.node()?;
        if !node.supports_conditional_metadata() {
            return kernel::abc::meta_store::rename_metadata_path(self, old_path, new_path, is_pas);
        }
        let result = bridge_block_on(
            &self.runtime,
            node.rename_metadata(
                self.to_zone_key(old_path),
                self.to_zone_key(new_path),
                is_pas,
            ),
        )
        .map_err(|error| proposal_error("ZoneMetaStore.rename_path", &error))?;
        require_metadata_success(&result, format_args!("ZoneMetaStore.rename({old_path})"))
    }

    fn resolve_stat_misses(
        &self,
        paths: &[&str],
    ) -> Result<Vec<kernel::abc::meta_store::StatLookup>, MetaStoreError> {
        self.resolve_stats(paths, |_, _, _| {
            Ok(kernel::abc::meta_store::StatLookup::Missing)
        })
    }

    fn resolve_shared_stat_misses(
        &self,
        paths: &[&str],
    ) -> Result<Vec<kernel::abc::meta_store::SharedStatLookup>, MetaStoreError> {
        use kernel::abc::meta_store::{
            NativeLookup, NativeReadSources, SharedStatLookup, StatLookup,
        };
        self.resolve_stats(paths, |node, state, key| {
            if node.file_reader_prepared() {
                if let Some(selected) =
                    node.applied_native_sources_covering(state, key, NativeLookup::File)?
                {
                    return Ok(SharedStatLookup::Native(NativeReadSources {
                        local_member: node.config().id,
                        zone_path: key.into(),
                        selected,
                    }));
                }
            }
            Ok(SharedStatLookup::Namespace(StatLookup::Missing))
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<KernelFileMetadata>, MetaStoreError> {
        self.own_writes_visible("list", prefix)?;
        let key = self.to_zone_key(prefix);
        let node = self.node()?;
        let fut = node.with_state_machine(move |sm: &FullStateMachine| sm.list_metadata(&key));
        let entries = bridge_block_on(&self.runtime, fut)
            .map_err(|e| MetaStoreError::IOError(format!("ZoneMetaStore.list({prefix}): {e}")))?;
        self.decode_listing(entries)
    }

    fn exists(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.get(path).map(|m| m.is_some())
    }

    fn coherence_key(&self) -> Option<usize> {
        // Deliberately does NOT resolve: this is asked on the apply path to
        // fan out dcache invalidation, and a metastore that has never served
        // an operation has nothing cached to invalidate. Once it has, it is
        // resolved, and this reports the real identity.
        match &self.binding {
            ZoneBinding::Ready(node) => Some(node.coherence_id()),
            ZoneBinding::Resident(zone) => zone.upgrade().map(|z| z.node.coherence_id()),
            ZoneBinding::Deferred { resolved, .. } => resolved.get().map(|n| n.coherence_id()),
        }
    }

    fn append_stream_entry(&self, stream_prefix: &str, data: &[u8]) -> Result<u64, MetaStoreError> {
        self.append_frame(stream_prefix, data, None)
            .map(|receipt| receipt.offset)
    }

    fn append_stream_once(
        &self,
        stream_prefix: &str,
        request: StreamRequest,
        data: &[u8],
    ) -> Result<StreamAppend, MetaStoreError> {
        self.append_frame(stream_prefix, data, Some(request))
    }

    fn stream_append_offset(
        &self,
        stream_prefix: &str,
        request: [u8; 32],
    ) -> Result<Option<u64>, MetaStoreError> {
        let node = self.node()?;
        bridge_block_on(
            &self.runtime,
            node.confirmed_read(|sm| sm.stream_append_offset(stream_prefix, &request)),
        )
        .map_err(|e| MetaStoreError::IOError(format!("stream receipt read: {e}")))
    }

    fn stream_idle_positions(
        &self,
        prefixes: &[&str],
        lease: &kernel::kernel::stream_delivery::StreamLease,
    ) -> Result<Vec<Option<u64>>, MetaStoreError> {
        let node = self.node()?;
        let consumer = lease.consumer();
        bridge_block_on(
            &self.runtime,
            node.confirmed_read(|sm| {
                let now = kernel::lock_manager::lock_now_secs();
                let mut idle = Vec::with_capacity(prefixes.len());
                for prefix in prefixes {
                    let range = sm.stream_range(prefix, &consumer, lease.key(), lease.id(), now)?;
                    idle.push(range.is_empty().then_some(range.start));
                }
                Ok(idle)
            }),
        )
        .map_err(stream_cursor_error)
    }

    fn stream_progress(
        &self,
        stream_prefix: &str,
        lease: &kernel::kernel::stream_delivery::StreamLease,
        expected: Option<u64>,
    ) -> Result<u64, MetaStoreError> {
        let node = self.node()?;
        let consumer = lease.consumer();
        let read = || {
            bridge_block_on(
                &self.runtime,
                node.confirmed_read(|sm| {
                    sm.stream_cursor(
                        stream_prefix,
                        &consumer,
                        lease.key(),
                        lease.id(),
                        kernel::lock_manager::lock_now_secs(),
                    )
                }),
            )
            .map_err(stream_cursor_error)
        };
        let Some(expected) = expected else {
            return read();
        };
        let next = expected
            .checked_add(1)
            .ok_or_else(|| MetaStoreError::NotCommitted("stream position exhausted".into()))?;
        let command = Command::CommitStreamFrame {
            stream_prefix: stream_prefix.to_owned(),
            consumer,
            lock_key: lease.key().to_owned(),
            lock_id: lease.id().to_owned(),
            expected,
            now_secs: 0, // leader admission stamps this field
        };
        let result = match bridge_block_on(&self.runtime, node.propose(command)) {
            Ok(result) => result,
            Err(RaftError::CommittedNotVisible { result, .. }) => *result,
            Err(e) => {
                let error = proposal_error(format_args!("commit stream frame {stream_prefix}"), &e);
                if matches!(error, MetaStoreError::OutcomeUnknown(_))
                    && read().is_ok_and(|position| position >= next)
                {
                    return Ok(next);
                }
                return Err(error);
            }
        };
        match result {
            CommandResult::Success => Ok(next),
            CommandResult::Error(reason) => Err(MetaStoreError::NotCommitted(reason)),
            _ => Err(MetaStoreError::OutcomeUnknown(
                "unexpected stream commit result".into(),
            )),
        }
    }

    fn get_stream_entry(&self, key: &str) -> Result<Option<Vec<u8>>, MetaStoreError> {
        let key_owned = key.to_string();
        let node = self.node()?;
        let fut =
            node.with_state_machine(move |sm: &FullStateMachine| sm.get_stream_entry(&key_owned));
        bridge_block_on(&self.runtime, fut).map_err(|e| {
            MetaStoreError::IOError(format!("ZoneMetaStore.get_stream_entry({key}): {e}"))
        })
    }

    fn stream_tail(&self, stream_prefix: &str) -> Result<u64, MetaStoreError> {
        let prefix_owned = stream_prefix.to_string();
        let node = self.node()?;
        let fut =
            node.with_state_machine(move |sm: &FullStateMachine| sm.stream_tail(&prefix_owned));
        bridge_block_on(&self.runtime, fut).map_err(|e| {
            MetaStoreError::IOError(format!("ZoneMetaStore.stream_tail({stream_prefix}): {e}"))
        })
    }

    fn seal_stream_segment(
        &self,
        stream_prefix: &str,
        base: u64,
        end: u64,
        content_id: &str,
        origin: &str,
        size: u64,
    ) -> Result<(), MetaStoreError> {
        // SC, exactly like `append_stream_entry`: the seal must be totally
        // ordered wrt appends (the offset sequencer is the raft log), so it goes
        // through `propose`. The apply's base==floor gate + content-addressing
        // make racing proposals from different nodes converge.
        let cmd = Command::SealStreamSegment {
            stream_prefix: stream_prefix.to_string(),
            base,
            end,
            content_id: content_id.to_string(),
            origin: origin.to_string(),
            size,
        };
        let result = bridge_block_on(&self.runtime, self.node()?.propose(cmd)).map_err(|e| {
            proposal_error(
                format_args!("ZoneMetaStore.seal_stream_segment({stream_prefix})"),
                &e,
            )
        })?;
        require_metadata_success(
            &result,
            format_args!("ZoneMetaStore.seal_stream_segment({stream_prefix})"),
        )
    }

    fn stream_floor(&self, stream_prefix: &str) -> Result<u64, MetaStoreError> {
        let prefix_owned = stream_prefix.to_string();
        let node = self.node()?;
        let fut =
            node.with_state_machine(move |sm: &FullStateMachine| sm.stream_floor(&prefix_owned));
        bridge_block_on(&self.runtime, fut).map_err(|e| {
            MetaStoreError::IOError(format!("ZoneMetaStore.stream_floor({stream_prefix}): {e}"))
        })
    }

    fn find_stream_segment(
        &self,
        stream_prefix: &str,
        seq: u64,
    ) -> Result<Option<StreamSegment>, MetaStoreError> {
        let prefix_owned = stream_prefix.to_string();
        let found = bridge_block_on(
            &self.runtime,
            self.node()?
                .with_state_machine(move |sm: &FullStateMachine| {
                    sm.find_segment(&prefix_owned, seq)
                }),
        )
        .map_err(|e| {
            MetaStoreError::IOError(format!(
                "ZoneMetaStore.find_stream_segment({stream_prefix}): {e}"
            ))
        })?;
        Ok(found.map(|(base, rec)| StreamSegment {
            base,
            end: rec.end,
            content_id: rec.content_id,
            origin: rec.origin,
            size: rec.size,
        }))
    }

    fn stream_earliest(&self, stream_prefix: &str) -> Result<u64, MetaStoreError> {
        let prefix_owned = stream_prefix.to_string();
        let node = self.node()?;
        let fut =
            node.with_state_machine(move |sm: &FullStateMachine| sm.stream_earliest(&prefix_owned));
        bridge_block_on(&self.runtime, fut).map_err(|e| {
            MetaStoreError::IOError(format!(
                "ZoneMetaStore.stream_earliest({stream_prefix}): {e}"
            ))
        })
    }

    fn list_stream_segments(
        &self,
        stream_prefix: &str,
    ) -> Result<Vec<StreamSegment>, MetaStoreError> {
        let prefix_owned = stream_prefix.to_string();
        let segs = bridge_block_on(
            &self.runtime,
            self.node()?
                .with_state_machine(move |sm: &FullStateMachine| sm.list_segments(&prefix_owned)),
        )
        .map_err(|e| {
            MetaStoreError::IOError(format!(
                "ZoneMetaStore.list_stream_segments({stream_prefix}): {e}"
            ))
        })?;
        Ok(segs
            .into_iter()
            .map(|(base, rec)| StreamSegment {
                base,
                end: rec.end,
                content_id: rec.content_id,
                origin: rec.origin,
                size: rec.size,
            })
            .collect())
    }

    fn trim_stream_segments(
        &self,
        stream_prefix: &str,
        up_to_seq: u64,
        trimmed: Vec<(String, String)>,
    ) -> Result<(), MetaStoreError> {
        // SC, like `seal_stream_segment`: a total order wrt appends/seals — the
        // apply's earliest<up_to<=floor gate makes racing trims converge.
        let cmd = Command::TrimStreamSegment {
            stream_prefix: stream_prefix.to_string(),
            up_to_seq,
            trimmed,
        };
        let result = bridge_block_on(&self.runtime, self.node()?.propose(cmd)).map_err(|e| {
            proposal_error(
                format_args!("ZoneMetaStore.trim_stream_segments({stream_prefix})"),
                &e,
            )
        })?;
        require_metadata_success(
            &result,
            format_args!("ZoneMetaStore.trim_stream_segments({stream_prefix})"),
        )
    }
}

/// The offset a committed append was applied at.
///
/// `propose` returned, so the entry is in the raft log, and the apply only ever
/// answers with its offset. Any other answer says nothing about whether the
/// entry landed — it must not read as a refusal, or a caller retries an entry
/// that is already there.
fn append_offset(stream_prefix: &str, result: CommandResult) -> Result<u64, MetaStoreError> {
    let unknown = |what: String| {
        MetaStoreError::OutcomeUnknown(format!(
            "ZoneMetaStore.append_stream_entry({stream_prefix}): the proposal committed, but {what}"
        ))
    };
    match result {
        CommandResult::Value(bytes) => <[u8; 8]>::try_from(bytes.as_slice())
            .map(u64::from_be_bytes)
            .map_err(|_| {
                unknown(format!(
                    "apply returned a non-u64 offset ({} bytes)",
                    bytes.len()
                ))
            }),
        CommandResult::Error(e) => Err(unknown(format!("apply answered with an error: {e}"))),
        _ => Err(unknown("apply returned no offset".to_string())),
    }
}

fn stream_cursor_error(error: RaftError) -> MetaStoreError {
    match error {
        RaftError::UnsupportedOperation(reason) => MetaStoreError::NotCommitted(reason.into()),
        other => MetaStoreError::IOError(format!("stream cursor read: {other}")),
    }
}

fn read_barrier_timeout(message: &'static str) -> MetaStoreError {
    MetaStoreError::Visibility(kernel::meta_store::VisibilityError {
        reason: kernel::meta_store::MetadataVisibility::ReadBarrierTimeout,
        message: message.into(),
    })
}

/// Preserve the state machine's answer even when a follower has yet to apply it.
fn proposal_error(operation: impl std::fmt::Display, e: &RaftError) -> MetaStoreError {
    if let RaftError::CommittedNotVisible { result, .. } = e {
        if let Err(rejected) = require_metadata_success(result, &operation) {
            return rejected;
        }
    }
    let message = format!("{operation}: {e}");
    let fallback = if e.proposal_outcome_unknown() {
        MetaStoreError::OutcomeUnknown
    } else {
        MetaStoreError::IOError
    };
    metadata_error(e, message, fallback)
}

fn metadata_error(
    e: &RaftError,
    message: String,
    fallback: fn(String) -> MetaStoreError,
) -> MetaStoreError {
    use kernel::meta_store::{MetadataVisibility, VisibilityError};
    let reason = match *e {
        RaftError::ReplicaBehind { required, applied } => {
            MetadataVisibility::ReplicaBehind { required, applied }
        }
        RaftError::CommittedNotVisible { index, applied, .. } => {
            MetadataVisibility::CommittedNotVisible {
                committed: index,
                applied,
            }
        }
        _ => return fallback(message),
    };
    MetaStoreError::Visibility(VisibilityError { reason, message })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::ZoneRaftRegistry;
    use tempfile::TempDir;

    /// Failures whose proposal may have committed: sent, with no answer.
    fn unanswered() -> [RaftError; 4] {
        [
            RaftError::Transport("connection reset".into()),
            RaftError::Timeout(10),
            RaftError::ProposalDropped,
            RaftError::ProposalOutcomeUnknown("lost".into()),
        ]
    }

    /// Failures that applied nothing: answered with a refusal, or never sent.
    fn applied_nothing() -> [RaftError; 4] {
        [
            RaftError::NotLeader { leader_hint: None },
            RaftError::ProposalRejected("configuration changed".into()),
            RaftError::EntryTooLarge { bytes: 2, limit: 1 },
            RaftError::NotSubmitted {
                endpoint: "https://100.64.0.27:2126".into(),
                reason: "connection refused".into(),
            },
        ]
    }

    /// A proposal that was sent without an answer may have committed; one the
    /// cluster refused applied nothing. The append error keeps them apart.
    #[test]
    fn append_errors_say_whether_the_entry_may_have_committed() {
        let append = |e: &RaftError| {
            proposal_error(format_args!("ZoneMetaStore.append_stream_entry(p/)"), e)
        };
        for unknown in unanswered() {
            assert!(
                matches!(append(&unknown), MetaStoreError::OutcomeUnknown(_)),
                "{unknown}"
            );
        }
        for refused in applied_nothing() {
            assert!(
                matches!(append(&refused), MetaStoreError::IOError(_)),
                "{refused}"
            );
        }
    }

    /// `put` and `delete` classify through the same helper as appends, so a
    /// caller can tell a write that may have landed from one that did not by
    /// the variant alone. Each keeps its own message prefix.
    #[test]
    fn put_and_delete_errors_say_whether_the_write_may_have_committed() {
        for operation in ["ZoneMetaStore.put(/a)", "ZoneMetaStore.delete(/a)"] {
            for unknown in unanswered() {
                match proposal_error(operation, &unknown) {
                    MetaStoreError::OutcomeUnknown(why) => {
                        assert_eq!(why, format!("{operation}: {unknown}"))
                    }
                    other => panic!("{operation} after {unknown} must not read as {other:?}"),
                }
            }
            for refused in applied_nothing() {
                match proposal_error(operation, &refused) {
                    MetaStoreError::IOError(why) => {
                        assert_eq!(why, format!("{operation}: {refused}"))
                    }
                    other => panic!("{operation} after {refused} must not read as {other:?}"),
                }
            }
            // Committed, only not applied here yet: the outcome is known, and the
            // message says the write is not undone.
            let committed = RaftError::CommittedNotVisible {
                index: Some(9),
                applied: 7,
                result: Box::new(CommandResult::Success),
            };
            let rejected = RaftError::CommittedNotVisible {
                index: Some(9),
                applied: 7,
                result: Box::new(CommandResult::Error("protected".into())),
            };
            assert!(
                matches!(proposal_error(operation, &rejected), MetaStoreError::IOError(message) if message.contains("protected"))
            );
            match proposal_error(operation, &committed) {
                MetaStoreError::Visibility(error) => assert_eq!(
                    error.reason,
                    kernel::meta_store::MetadataVisibility::CommittedNotVisible {
                        committed: Some(9),
                        applied: 7
                    }
                ),
                other => panic!("a committed {operation} must not read as {other:?}"),
            }
        }
    }

    /// Once `propose` returns the entry is committed, so an answer without a
    /// usable offset is an unknown outcome, never a refusal to retry.
    #[test]
    fn a_committed_append_without_an_offset_may_have_landed() {
        assert_eq!(
            append_offset("p/", CommandResult::Value(7u64.to_be_bytes().to_vec())).unwrap(),
            7
        );
        for answer in [
            CommandResult::Value(vec![1, 2, 3]),
            CommandResult::Error("apply refused".into()),
            CommandResult::Success,
        ] {
            match append_offset("p/", answer) {
                Err(MetaStoreError::OutcomeUnknown(why)) => {
                    assert!(why.contains("the proposal committed"), "{why}");
                }
                other => panic!("a committed append must not read as {other:?}"),
            }
        }
    }

    /// Two mounts of ONE zone keep disjoint key spaces when they declare
    /// disjoint subtrees — and alias when they do not.
    ///
    /// The second half is the bug, reproduced: with `"/"` (what every mount
    /// exposed before a subtree could be declared) `/agents/win-ai` and
    /// `/conversations/win-ai` are the SAME zone key, which is how three
    /// top-level namespaces came to be one tree with three names on a live
    /// cluster — `readdir /agents` answered with conversation ids and session
    /// ids, and `stat /agents/<cid>/transcript` found a conversation.
    #[test]
    fn declared_subtrees_keep_sibling_mounts_of_one_zone_disjoint() {
        // Asserted through `compose_zone_key`, the function `to_zone_key`
        // actually calls, and from the CALLER-FACING path — which is the thing
        // that collided. A helper that only saw mount-relative strings would be
        // asserting a step rather than the mapping.
        let agents = compose_zone_key("/agents", "/agents", "/agents/win-ai");
        let conversations =
            compose_zone_key("/conversations", "/conversations", "/conversations/win-ai");
        assert_eq!(agents, "/agents/win-ai");
        assert_eq!(conversations, "/conversations/win-ai");
        assert_ne!(
            agents, conversations,
            "sibling mounts of one zone must not share a key"
        );

        // Negative control — the old behaviour, which IS the defect: with every
        // mount exposing the zone's root, two different caller paths land on
        // one key.
        assert_eq!(
            compose_zone_key("/agents", "/", "/agents/win-ai"),
            compose_zone_key("/conversations", "/", "/conversations/win-ai"),
            "with no declared subtree the two paths collide, which is exactly \
             the aliasing the subtree exists to remove"
        );
    }

    /// `split_subtree` is the inverse, and refuses keys outside the subtree.
    ///
    /// `None` is the load-bearing case: every mount on a zone sees every key
    /// that zone commits, so the `/agents` mount is handed `/conversations/...`
    /// applies. Translating one would evict a cache entry that does not exist
    /// and leave the real one stale — a read-your-writes failure with no error.
    #[test]
    fn split_subtree_round_trips_and_rejects_foreign_keys() {
        assert_eq!(
            project_zone_key("/", "/agents", "/agents/win-ai").as_deref(),
            Some("/win-ai")
        );
        assert_eq!(
            project_zone_key("/", "/agents", "/agents").as_deref(),
            Some("/")
        );
        assert_eq!(
            project_zone_key("/", "/agents", "/conversations/9d41ae"),
            None,
            "a sibling mount's key is not this mount's to translate"
        );
        // A prefix that is not a path boundary is not a match either.
        assert_eq!(project_zone_key("/", "/agents", "/agentsmith/x"), None);
        // Whole-zone mounts translate everything, unchanged.
        assert_eq!(
            project_zone_key("/", "/", "/conversations/9d41ae").as_deref(),
            Some("/conversations/9d41ae")
        );
    }

    /// A caller path composes to a key and back to the same caller path.
    ///
    /// Round-tripped through the two functions the store actually uses —
    /// `compose_zone_key` on the way in and `split_subtree` + `zone_key_to_global`
    /// on the way out — so a mismatch between them cannot hide behind a helper
    /// that only one side calls.
    #[test]
    fn subtree_composition_round_trips() {
        for (mount_point, subtree, full_path) in [
            ("/", "/", "/win-ai/transcript"),
            ("/agents", "/", "/agents/win-ai/transcript"),
            ("/agents", "/agents", "/agents/win-ai/transcript"),
            ("/agents", "/agents", "/agents"),
            // A subtree exposed at the namespace root: the local mount path and
            // the declared subtree are independent, so this shape is legal and
            // its key must still carry the subtree.
            ("/", "/agents", "/win-ai/transcript"),
            (
                "/conversations",
                "/conversations",
                "/conversations/9d41ae/transcript",
            ),
        ] {
            let key = compose_zone_key(mount_point, subtree, full_path);
            let back = project_zone_key(mount_point, subtree, &key)
                .unwrap_or_else(|| panic!("{key} fell outside its own subtree {subtree}"));
            assert_eq!(
                back, full_path,
                "compose then split must return the caller's path for \
                 ({mount_point}, {subtree}, {full_path})"
            );
        }
    }

    #[test]
    fn zone_key_to_global_maps_by_mount_point() {
        // Root (or empty) mount ⇒ identity.
        assert_eq!(
            project_zone_key("/", "/", "/win-ai/transcript").unwrap(),
            "/win-ai/transcript"
        );
        assert_eq!(project_zone_key("", "/", "/x").unwrap(), "/x");
        // A mounted zone prepends its mount point (no double slash).
        assert_eq!(
            project_zone_key("/agents", "/", "/win-ai/transcript").unwrap(),
            "/agents/win-ai/transcript"
        );
        // The zone's own root key maps to the mount point itself.
        assert_eq!(project_zone_key("/agents", "/", "/").unwrap(), "/agents");
    }

    /// Metadata fields with wire representations survive encode and decode,
    /// including ownership used by callers after a cold read or replication.
    #[test]
    fn proto_roundtrip_preserves_kernel_fields() {
        let meta = KernelFileMetadata {
            path: "/docs/readme.md".to_string(),
            size: 1024,
            content_id: Some("hash".to_string()),
            gen: 17,
            version: 3,
            entry_type: 0, // DT_REG
            zone_id: Some("zone-a".to_string()),
            mime_type: Some("text/markdown".to_string()),
            created_at_ms: Some(-1),
            modified_at_ms: Some(1_796_100_000_731),
            last_writer_address: Some("nexus-1:2028".to_string()),
            target_zone_id: Some("sharedzone".to_string()),
            target_subtree: Some("/agents".to_string()),
            link_target: None,
            owner_id: Some("user-alice".to_string()),
        };
        let restored = proto_to_kernel(&kernel_to_proto(&meta).unwrap()).unwrap();
        assert_eq!(restored, meta);

        assert!(kernel_to_proto(&KernelFileMetadata {
            modified_at_ms: Some(i64::MAX),
            ..meta.clone()
        })
        .is_err());

        let legacy = KernelFileMetadata {
            created_at_ms: None,
            modified_at_ms: None,
            owner_id: None,
            ..meta
        };
        assert_eq!(
            proto_to_kernel(&kernel_to_proto(&legacy).unwrap()).unwrap(),
            legacy
        );
    }

    /// Pure-function translation is unit-testable without a live
    /// ZoneConsensus — build a stub struct literal and exercise the
    /// helpers directly. (Field-level construction isn't possible
    /// because ZoneConsensus is opaque; instead we test the helpers
    /// by decomposition: any path whose translation is independent
    /// of consensus can be covered here.)
    fn translate_roundtrip(mount_point: &str, full: &str) -> String {
        // Mirror ZoneMetaStore::to_zone_key / to_global_path without
        // constructing a live node.
        let zone_key = if mount_point == "/" || mount_point.is_empty() {
            full.to_string()
        } else if full == mount_point {
            "/".to_string()
        } else {
            let with_trailing = format!("{}/", mount_point);
            full.strip_prefix(&with_trailing)
                .map(|r| format!("/{}", r))
                .unwrap_or_else(|| full.to_string())
        };
        if mount_point == "/" || mount_point.is_empty() {
            zone_key
        } else if zone_key == "/" {
            mount_point.to_string()
        } else {
            format!("{}{}", mount_point, zone_key)
        }
    }

    #[test]
    fn translate_nested_mount_roundtrip() {
        // Typical federation layout: /corp mount, file at /corp/eng/readme.md
        assert_eq!(
            translate_roundtrip("/corp", "/corp/eng/readme.md"),
            "/corp/eng/readme.md"
        );
        // Mount root itself
        assert_eq!(translate_roundtrip("/corp", "/corp"), "/corp");
    }

    #[test]
    fn translate_root_mount_is_identity() {
        // Root zone uses "/" — translation is a no-op.
        assert_eq!(translate_roundtrip("/", "/foo/bar"), "/foo/bar");
        assert_eq!(translate_roundtrip("/", "/"), "/");
    }

    #[test]
    fn translate_deeply_nested_mount() {
        // Crosslink case: /family/work mount also points at same zone
        assert_eq!(
            translate_roundtrip("/family/work", "/family/work/doc.txt"),
            "/family/work/doc.txt"
        );
        assert_eq!(
            translate_roundtrip("/family/work", "/family/work"),
            "/family/work"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sync_methods_are_safe_inside_tokio_runtime() {
        let tmp = TempDir::new().unwrap();
        let registry = ZoneRaftRegistry::new(tmp.path().to_path_buf(), 1);
        let runtime = tokio::runtime::Handle::current();
        let node = registry
            .create_zone("corp", &runtime)
            .expect("create test zone");
        let store = ZoneMetaStore::new(node, runtime, "/corp".to_string());
        let path = "/corp/doc.txt";
        let meta = KernelFileMetadata {
            path: path.to_string(),
            size: 5,
            content_id: Some("hello-hash".to_string()),
            gen: 1,
            version: 1,
            entry_type: 0,
            zone_id: Some("corp".to_string()),
            mime_type: Some("text/plain".to_string()),
            created_at_ms: None,
            modified_at_ms: None,
            last_writer_address: Some("nexus-1:2126".to_string()),
            target_zone_id: None,
            target_subtree: None,
            link_target: None,
            owner_id: None,
        };

        store.put(path, meta.clone()).expect("put from runtime");
        let got = store
            .get(path)
            .expect("get from runtime")
            .expect("metadata");
        assert_eq!(got.path, path);
        assert_eq!(got.content_id, meta.content_id);
        let listed = store.list("/corp").expect("list from runtime");
        assert_eq!(listed.len(), 1);

        registry.shutdown().released().await;
    }
}
