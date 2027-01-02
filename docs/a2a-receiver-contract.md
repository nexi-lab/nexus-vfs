# A2A receiver and stream contract

This document specifies the target and the checks required to retire legacy
behaviour. The presence of a type or a local test does not qualify a deployed
node, a remote client or a host adapter.

## Public surface

SudoCode, Codex and Claude Code should expose the same two A2A model tools.

* `agent_list()` returns entries with `name`, optional `description` and
  `active`. When a valid presence report is incomplete, keep the authorized
  addresses and include a warning. In that case `active: false` means activity
  is unknown. Never infer offline status from a failed directory read.
  Listing is read-only. It neither drains queued send results nor polls attention.
  Use the exact address accepted by `send` as the returned name. In particular,
  a subagent display name is not necessarily a unique routing address. Resolve
  collisions before exposing the row. A selected UI may filter by activity.
* `send` takes named fields `to`, `message` and `summary`. Supply nonempty text
  and a nonblank preview. Optional `delivery` accepts `steer` or `queue`.
  Delivery can wake a host. Message text cannot grant permissions, cancel
  work or stop a receiver.
  A reply is a new send. A local consumption receipt never sends a message back.

Identity, discovery, addressing and delivery policy belong in A2A. The VFS
owns ordering, durable replay, wait mechanics and conditional changes. A host
adapter owns integration with its input journal and wake mechanism. A controller
uses authorized ACP operations for prompt, cancel, permissions, attention and
lifecycle. A separately addressable worker can take normal messages. Keep
session control separate even if transports share a connection. Evaluate
embedding MCP only after the tool and recovery contracts converge.

### Compatibility checks for discovery

The current SudoCode model tool and peer navigator read the same directory.
Keep one source for those facts. Project the public name from the routing
address. The navigator may still need the address kind and display label.
Check the same task registry and persisted task identities as the send path.
If a task and a peer share an address, refuse ambiguity before dispatch.
A stale task must never silently redirect a message to a different peer.

Both managed hosts query the same runtime_directory.presence_v2 service.
It returns one state per observed name and a separate completeness flag.
A missing name means offline only in a complete response. A partial response
leaves missing names unknown, even if the local registry answered. A failed
call remains an error. The managed service uses its host identity. A separate
managed child uses its authenticated mailbox connection without registering
another runtime or acquiring its host's control rights.

Use `nexus_cluster::service_decls(ctx, Some(provider))` to supply a cohost
runtime. The cluster keeps the managed child profile, the authenticated
control grant store and the original installation order. Replacing the
managed service after assembly discards those settings. Remembered consent
is scoped to the controller and conversation. Detaching a controller
leaves the terminal and its peer receiver running.

Codex enrollment, Codex autojoin and Claude MCP previously verified the owned
actor and ACP session using the authenticated audit on a successful directory
call. Preserve that authentication independently of the model-visible rows.
Test a failed presence read with a valid binding and a successful read with
the wrong binding. The first must report discovery failure without revoking
a verified receiver. The second must never admit an unverified receiver.
Keep the empty request consistent through the native tool, hook validation,
ACP, SDK audit digest and MCP. Verify that repeated discovery leaves pending
send results untouched and that a later send can still report them.

## One data path per pair

The shared `a2a::PeerEnvelope` defines the peer fields, defaults, delivery
mode and JSON encoding used by SudoCode, admission, import and reception.
The three-field `MailboxEnvelope` remains a lossy projection for existing
clients. Replay uses the original stamped bytes, including unknown fields.
Only named JSON objects enter a durable conversation. Parsing an old label
cannot make it an operation. A host supplies its own prompt rendering and
derives verification from its receiving connection.

```text
/agents/A/conversations/B  -> /conversations/<cid>
/agents/B/conversations/A  -> /conversations/<cid>
/conversations/<cid>/transcript                 DT_STREAM
```

The indexes discover peers. Derive the conversation ID from the authenticated
pair using the existing address functions. A peer may write an index. Never
trust it to redirect an authorized read or watch to an arbitrary destination.
A link names the conversation root. The canonical transcript leaf is the data
and progress address. Resolve the owning zone and authorize the actual target.

Provision in the caller's namespace. For each directory, link or stream,
authorize the selected mount and retain its store through lookup and creation.
Propagate lookup failures. A legacy regular-file index can remain in place.
A new link must point to the expected root. Publish the transcript last. Only
a DT_STREAM at that path in the same namespace permits the fast path. This
ordering handles an interrupted first send. It does not repair later removal
of an index or make creation across different mounts a single transaction.

For each read, receipt lookup or progress update, resolve the selected
mount again. Check links within that installation, authorize the resolved
name and check its record owner before using a cached stream. Reuse the
selected route for classification. A live WAL handle is insufficient if
the current view requires a scoped owner. After a wait and at commit the
kernel rechecks the lease, stream key, authorization and backend. These
checks do not give a deleted and recreated stream a new durable identity.

Use Tier 2 `KernelConvenience::read` and `write` over `sys_read` and
`sys_write` for provisioned streams. A normal file write has different
semantics. Reuse the existing blocking read at the returned next offset.
Treat offsets as opaque between backends. Keep a single implementation for
native and bridged receivers. No client-managed reader files, seen sets,
ordering of auxiliary writes or conflict resolution in the target design.

### Durable stream requirements

* The authority assigns each frame's offset at commit. The frame, tail and
  optional idempotency record share one transaction and snapshot boundary.
  Scope the caller's stable request ID to the stream incarnation and verified
  producer. Replay of the same ID and same logical bytes returns the original
  offset. Reject changed bytes. Exclude server-generated retry timestamps from
  the logical identity. Keep an explicit retention contract across trim and
  restore. An expired or ambiguous ID must never silently create a second send.
* Progress belongs to an authenticated consumer of this stream. Return a
  receipt binding that consumer, stream incarnation, observed consumer revision,
  next offset and current receiver authority. The Tier 2 commit operation
  uses a conditional metadata change. Check authority and position at the
  serialization point. Tail growth or another consumer's commit cannot
  invalidate the receipt. Guard against skipping gaps, rollback, stale owners
  and newly created streams at an old path. Resolve retries internally by
  reading authoritative progress. Never overwrite another consumer.
* Extend the existing write and conditional metadata machinery first. A
  read-before-append check or two unrelated writes cannot provide atomicity.
  Old nodes must reject unsupported guarantees before side effects. Require
  compatible readers of the replicated log before enabling new mutations.
  Protected streams retain their record-owner checks.

### Ownership and waiting

* One logical receiver owns an Agent's incoming delivery across all peers.
  The same public name can map to multiple sessions. Even two attachments
  sharing history need a common input sequencer. Prefer a fenced runtime
  binding where available. Otherwise use one Agent-scoped lease. A semaphore
  slot, a parked read and an online directory entry cannot substitute for the
  receiver's authority. A lease must remain valid when progress commits.
* Named locks key by routed path. Opposite index names are independent.
  Locking each index would allow split ownership across peers. A lease on
  `/agents/A/conversations` conflicts with child leases and coexists with the
  old sibling `receiver.lock`. Keep one interoperable key until old holders
  have drained or both versions resolve one authority. Require self-only
  acquisition independently of permission to publish a peer index. Keep the
  initial receiver valid before a first peer exists.
* Runtime attention is per session. Use the managed instance state and reason.
  Preserve historical `/agents/<name>/state` data without appending to it.
  Kernel parked-reader counts are node-local diagnostics. Waiting, online,
  receiving and waiting for permission are distinct observations.
* For known streams wait on readable data at the durable position. For newly
  discovered peers, arm the authorized index watch before re-enumerating the
  directory. Reconcile after each one-shot wake, timeout, disconnect or restart.
  A re-arm alone can miss a write. Readers must also handle an index visible
  before its transcript. Reuse `sys_watch` with registration and recheck before
  considering a separate revision API. Events are hints. Replicated metadata
  converges in an owning zone, while mounts and registered waiters are local.
  Wake only after apply using the zone and canonical key, without replaying
  mutation observers. Test peers with different mount names.

## Consumption and recovery

| State | Evidence required |
| --- | --- |
| Stored | The authoritative stream committed a frame and assigned its offset. |
| Submitted | The adapter submitted this delivery to the target host. |
| Consumed | The host durably accepted the complete identified input in the intended session and the adapter can reconcile that fact. |

Bind a delivery to the source frame interval, authenticated recipient,
destination session and content identity. Assemble all windows before
confirmation. A notification, callback, partial window, queue response or a
new turn alone cannot prove consumption. Advance only the contiguous consumed
prefix. A crash after host acceptance but before cursor commit must reconcile
against the same host receipt before resubmission. On pending, rejected or
unknown results retain the unconfirmed input. Reconcile by identity, bound
retries and report unresolved cases. Delivery may repeat when a host cannot
prove the outcome. Replied and Completed are separate application behaviours.

## Current migration boundary

The embedded kernel uses the same one-shot watch registry for ordinary
`sys_watch` and `watch_with_recheck`. The latter arms a watch, runs a
caller-owned state read outside the registry lock and returns either that
read's result or a wake/timeout. An early result unregisters the watch.
The one-shot buffer keeps just the first matching event. Both authorized
local stream write paths notify the same canonical key. A new local link
emits a metadata event on the index name. For an existing stream the watch
matches the resolved zone and literal path, including when the path contains
glob characters. The Raft apply observer routes fresh stream notifications
through that same zone-aware wakeup. Patterns and paths without a resolved
stream retain the legacy path-only matching behaviour. A wake is only a
hint. Authorize and read the target again before delivering any content.
The raw remote Watch RPC still has no atomic state recheck. A remote
receiver uses the service's directory wait described below, including for
replicated link creation.

Local locks and versioned Raft exclusive leases expire conflicting ancestors
and descendants under the same mutex before acquisition. Unversioned Raft
`AcquireLock` keeps its original replay semantics. A lease on the actor
directory also prevents unrelated workspace and session locks. The embedded
receiver therefore uses the existing agent-scoped advisory key during
migration. Both generations use `a2a::receiver_resource`. Its spelling
`/agents/A/receiver.lock` is internal to A2A. It creates no VFS inode.
The standalone disk client prefixes its own root and takes an OS file lock.
Never switch just one side to the conversations
directory. Retiring the key requires a common fenced binding across clients
and a migration of the durable cursor's resource binding.

Managed sessions no longer provision or publish a name-scoped attention
stream. The historical path helper remains available for compatible callers.
This does not change agent discovery, retire existing reader registers or
alter the default model tool list. The durable requirements above remain
open until the storage, transport and host tests below pass.

### First contact and reconnect

The embedded receiver can scan with `peers(&[], 0)` before any contacts
exist. Pass the previous list and a bounded timeout to wait for direct
child publications. The index key is the literal directory in the owning
zone. Two nodes may mount its subtree under different visible names. The
same registry and one-shot guard back the ordinary watch and the scoped
directory wait. The guard registers first, then checks the current listing.
It drops on early return, read failure, wake or timeout. A changed route or
lost permission invalidates the wait. Read failures propagate. A genuinely
missing contact directory starts empty.

An applied metadata row may wake a directory waiter. The existing Raft
projection selects successful publications. Committed refusals cannot
publish a child. Apply never resolves a mount or calls a mutation hook.
Only the receiver's next authorized scan supplies peer names, including
legacy regular-file indexes. The target in a peer-supplied link cannot
select a transcript. A publication can be unrelated or repeated. This
wait is a discovery hint, with no ordering guarantee for arbitrary file
changes, removal, rename or snapshot installation. Always rescan after
reconnecting. An index may appear before the first transcript, so keep
the peer pending through provisioning and recheck its canonical stream.
A discovery hint cannot advance progress or prove host consumption.

### Opt-in consumption

Provision with `ensure_durable_conversation` or its remote equivalent,
`sys_setattr(DT_STREAM, io_profile="wal", capacity=0)`. Zero keeps sealed
segments. Cold storage bounds the hot working set while transcript disk use
grows with history. Budget separately for any retained legacy receipts and
the [bounded ticket window](#opt-in-durable-writes). Expiring a receipt
never deletes a frame or advances a consumer. Offline participants may
have no recorded position yet. Trimming based on byte count or only on
known positions could lose their first frame.

The former 65,536-byte mailbox ring is for legacy fallback. Its capacity
would set a finite WAL retention budget. A typed keep-forever reopen and
durable consumer progress both reject that configuration, even on an empty
log. Neither operation rewrites the budget. A generic keyed append alone
does not opt a rolling log into durable consumption. Stat exposes the live
tail and cannot establish retention.

The embedded service calls `Receiver::claim(kernel, ctx, ttl_secs)` once per
actor and `receiver.next(peer, timeout_ms)` for each known peer. The caller
must provide the authenticated operation context. The service derives the
receiver from its agent identity and computes the pair's canonical address.
No message or peer index supplies a receipt, a cursor or the receiving actor.
The caller renews while active, releases on shutdown and handles loss of
ownership. Drops leave an unrenewed lease to expire.

An embedded service calls `frame.commit()` after durable host acceptance.
To release the frame earlier, keep its opaque, non-serializable read receipt
and call `receipt.commit(&kernel, ctx)` with the current authenticated context.
Both forms use the same proof and implementation. A receipt binds the path,
lease, stream and original offset. The caller cannot supply a new position.
Ordinary `sys_setattr` retains its existing integer entry type and signature.

The operation changes a consumer attribute of the existing stream. It adds
no data, does not move the tail and never wakes a reader waiting for a new
frame. Giving a writer this power via `sys_write` would conflate two separate
permissions. Advancing on `sys_read` would lose a frame when a host refuses
the input. A general inode revision would change on unrelated appends, and
a separate cursor file would need another transaction to fence a lost lease.
The receipt itself authorizes a single conditional advance without a new
syscall, a general metadata patch or unused mount arguments.

`Kernel::read_next` combines a confirmed position read with the existing
blocking stream read and rechecks authority, target and position before
returning a frame. Commit checks that same authority and target, then
conditionally advances progress on the original WAL backend. The receipt
can spend just one frame. A changed target, missing entry, incorrect type,
expired or replaced holder, different principal or out-of-range position
cannot advance the cursor. A consumer behind retention needs recovery. The
kernel never skips missing history. A timeout does not establish ownership.

A claim normalizes the named resource before routing and permission checks.
The consumer must be able to read and write its own lease resource. It
only needs read access to the source transcript. Before renewing, reading
or committing, the kernel rechecks the principal and both resource rights
against one captured route and permission provider. It requires the original
zone, routed lock key and underlying lock table. A new coordinator wrapper
over the same table is valid. Changing the mount to another subtree or
replacing the table invalidates the handle. A release always targets the
original grant. Resource authorization and transcript authorization are
independent checks. Neither is a transaction with a concurrent policy change.

Grant, renewal and progress share one exclusive-holder predicate. It checks
the sole mutex holder, grant ID, owner tag and the half-open lease interval.
Renewal never creates a holder. It uses the stream delivery codec and an
explicit renewal discriminant so an older decoder cannot mistake a delayed
heartbeat for a new grant. The existing advisory lock commands keep their
original log semantics. Qualify every replica with the complete codec before
activation, including the renewal command.

The Raft leader stamps grant, renewal and progress proposals at admission.
Apply checks the ordered lease state against that timestamp, including on
retries. A later owner fences earlier receipts. Expiry is measured at
admission, so a delayed reply does not extend the lease. Each durable cursor
contains the next offset and a digest of its authority resource. A retry
within an already consumed prefix is harmless. Other writers and consumers
can progress without changing this revision. Storage metadata stays in the
same WAL table as the data and survives snapshot restore.

These APIs are for trusted embedded callers. They do not expose raw lease
IDs or user-chosen positions on an RPC. They do not attest to host acceptance
or serialize two tasks sharing an already granted lease. Keep one dispatcher
per receiver and advance only after reconcilable host consumption. The local
backend reference detects replacement in a live kernel. Across replicas the
identity is still the zone and WAL path, so do not reuse deleted paths as
fresh streams. Legacy migration, host delivery and guarded record lifetimes
remain separate qualification requirements.

### Receiving over an authenticated connection

A host can use `RemoteReceiver::claim(&rpc)`, then the same `peers`, `next`,
`frame.commit()`, `renew` and `release` operations as an embedded receiver.
A host with a different authenticated client can use
`RemoteReceiver::claim_with` and supply its existing bounded, single-attempt
Call. Both paths use the same request, outcome and receipt implementation.
Match `receiver.actor()` and `receiver.zone()` to the intended destination
before reading. The server derives both from the authenticated context.
It never accepts a target name in a claim. Keep the connection bound to
one runtime and credential. Forward successful payloads only, including
typed negative results. An RPC error, an error
payload or a lost reply leaves the outcome unknown. The adapter must retain
its local resource restrictions. For a client unable to check its narrowed
scope, refuse the operation before sending. Never derive authority from
descriptor or environment data alone.

These are adapter operations. The model sees no RPC, cursor or receipt.
The existing generic Call routes `a2a.receive_v1` to the registered A2A
service on authenticated boot. Boot without authentication retains only
the stamping hook. The service requires a local authenticated agent subject
and obtains its identity from each request. An embedded caller must use
the same authenticated subject, including the owning user and the matching
agent and subject IDs. Setting only an agent name on a user context must
fail before taking a seat. A different principal can derive a different
durable position on the very same transcript. An incoming message cannot
select a receiving actor, storage path, lease ID or progress value.

One runtime holds the transient seat handles and read proofs. It keeps
neither message bodies nor caller credentials between calls. The VFS owns
durable progress. Use one dispatcher per seat and return to the same runtime.
The remote service and client share one 30-second lease. A claim must
name that exact lifetime in `lease_seconds`. This is a compatibility
check, not a duration selected by the caller. Missing and mismatched
values fail before acquisition. In particular the previous experimental
empty claim assumed 60 seconds and cannot safely reuse a shorter grant.
Old seats keep their original expiry. Never force-release a busy seat.

The VFS measures expiry from the whole Unix second of admission.
The expiry second already belongs to a possible successor. For example, a
grant at 100.999 can expire at 130.000. Both the service and the host budget
at most 29 seconds from the start of their claim or renewal request. Time
spent waiting for the reply counts. Moving a receiver into an inbox preserves
this budget. Renew early and bound waits to 10 seconds or less, strictly
below the remaining budget.

The local window takes the greater elapsed time from the monotonic and
wall clocks to account for suspend. Observed wall-clock rollback, expiry
or an unconfirmed renewal retires the window. No cached input is offered
again through a retired inbox. This bounds reuse under normal clock rates.
It cannot detect arbitrary leader clock jumps or early revocation. The VFS
independently verifies the live grant at every progress update.

Concurrent calls on a busy seat return
`Busy`. No blocking wait holds the global handle table. The service admits
up to 4,096 seats and 128 outstanding contacts per seat. A new claim
reclaims expired slots. A restart loses handles. Reclaim the seat after
lease expiry, then scan contacts and read at the durable position.

For ordinary messages, move the checked receiver into `into_inbox()`.
This consumes the raw reader. Keep one dispatcher through discovery,
presentation and confirmation. Poll `head(peer, timeout_ms)` for a half-open
interval and an optional `PeerOffer`. It borrows the exact bytes of the
retained proof and owns the checked `PeerRecord` for the host. Only the
original bytes preserve unknown extensions. A host can move the record
into its input queue without keeping the proof alive or decoding it again.
An empty interval records the observed position
when there is no input. A repeated request for pending input uses the same
frame and the same local `PeerReceipt`. After durable host acceptance use
`commit(peer, interval, Some(&receipt))`. The dispatcher checks both bounds
and the identity of the pending read. Renewing a grant keeps the receipt
valid. Reacquiring it requires a fresh read, even at the same position.
An earlier receipt, a different peer's receipt or an empty observation
cannot submit a commit. Only the dispatcher interprets the record width of
`receive_v1`.
The service accepts only the original opaque proof.
If the response is lost, the next scan first reconciles that exact proof.
A failed renewal or server refusal retires the local dispatcher. A retained
frame alone cannot renew it.

Use `PeerRecord::delivery_id()` to correlate host input across reads. This is
independent of the opaque authority to advance the cursor. A nonempty send ID
binds the known fields in their original serialization order, regardless of
storage position. For older messages without IDs, A2A also binds the path,
storage kind and original location. A stream uses the exclusive end and the
byte offset within that frame. A JSONL file uses the absolute line start.
Legacy readers use `PeerRecord::stream` or `PeerRecord::json_line` to preserve
the same identities. Durable adapters use the offered record directly.

The dispatcher shares the ordinary envelope check with offline migration.
It can consume one of the receiver's own writes in a scan, returning its
new position with no inbound offer. Continue scanning on the next pass.
The service checks the pair and record before allocating a proof, including
for a raw RPC reader. Session controls, misaddressed frames and unverified
batches return `IncompatibleFrame`. A canonical transcript not yet visible
returns `MissingTranscript`. Neither consumes a pending slot or advances
that contact. Keep all other contacts available. Recheck on later scans and
preserve incompatible data for recovery by an authorized operator. A transport
failure, an ownership failure or an authorization refusal is never a local
skip. At capacity, defer fresh contacts while serving already offered heads.
A partial scan cannot describe the total backlog.

If the dispatcher has room but the service reports its proof limit, at
least one pending proof is unavailable to this dispatcher. This can happen
after losing a read reply or transferring a raw reader. The inbox returns
`Lost` and retires the grant, including its cached offers. Release it,
reclaim the seat, then rescan from the durable positions and reconcile
with host history. This recovery issues no commit. A short-lived lock
conflict or an insufficient wait budget still returns `Busy` and keeps
the current offers usable. A raw reader at the service limit also gets
`Busy` because it may still hold every proof.

A raw read returns a complete UTF-8 transcript frame and an opaque proof.
Use `next_with_position` for hosts that distinguish retired frames from
unknown ones. It returns the observed position even on an empty read.
An empty read grants no commit authority. A successful empty reread
also retires any outstanding proof for that contact. A lost read reply
alone does not advance the consumer or confirm a previous commit.
The client checks the same lease window for raw reads, contact discovery,
proof commits and automatic delivery. It checks the remaining wait budget
before a read and the window again before handing back data. A proof keeps
only a weak reference to its issuing authority. A concurrent operation
can return `Busy` without sending a request. A confirmed renewal preserves
existing proofs. An attempted renewal with an unknown outcome retires them,
even if the server renewed the lease. The client can still explicitly release
the original handle. A successful commit reply reports that specific
commit, even when no time remains for a subsequent read.

Moving a raw reader into an inbox transfers its remaining time and connection
without renewing. The handoff waits for an executing call and revokes previous
raw proofs before the inbox can operate. Read the head again through the
inbox. Neither the old proof nor an offset alone can confirm it. This local
check complements the authoritative VFS check at commit.

Before injecting any input, the adapter must validate the envelope,
direction and kind, including whether it belongs to the control plane.
A reread replaces the proof for that contact. A commit spends only the
proof it names. A host can retain the frame alongside its receiver while
waiting for input acceptance. A retained frame holds only a weak reference
to its issuing connection. A dropped or released seat cannot be used to
submit a late commit. Keep the same frame for repeated views, including
unread hints, partial presentations and ACK reconciliation.

The service keeps the most recent successful proof for each of the last
128 distinct contacts to commit, in commit order. Reading another record
or committing a different peer does not immediately displace it. Retrying
rechecks the VFS lease and permission and never advances the next record.
After eviction a retry returns `Lost`. On a lost response retry the
same proof while available. If the proof is lost or
the outcome is unknown, recover from the durable position and reconcile
the host journal. Never infer the previous attempt failed from a later
refusal. The client issues each service call once and never falls back to
a legacy register. A successful VFS commit alone cannot prove the host
accepted the input. Keep legacy consumers on their existing path until
their history has been migrated and their host journals are qualified.

### Private managed-child binding

The owner can select an already provisioned stream namespace with
`connection.peerStorage` set to `"vfs-stream-v1"` in the managed child
profile. The daemon forwards that exact connection over the private stdio
prelude. Omission keeps the legacy bytes. Null, unknown modes and stream
declarations without authenticated senders fail admission. A previous
strict decoder rejects the new field. Rust callers constructing a
`BootstrapConnection` explicitly supply `PeerStorage::Legacy` for an
unchanged deployment.

The declaration conveys no permission. The child must retain the original
scoped connection, match the registered actor and zone, and check local
opt-in before using stream receipts. Agent labels, ACP requests and peer
messages cannot select a storage mode. This does not switch an in-process
cohost or convert an existing mailbox.

An embedded host selects storage independently at daemon startup. It
binds the planted agent context to `RemoteReceiver::claim_embedded` on
the installed A2A service. The local call uses the same seat, proofs,
bounded watches and commit handler as the transport. Missing service
registration fails the claim. Both hosts submit keyed frames through
`KernelConvenience::write_stream_once`, which checks the receipt from the
same single-write kernel path as `sys_write`. Neither host maintains a cursor file.

An authenticated node controller has a principal of the form `node/<id>`.
The ACP mailbox derives the same channel transcript from both identities
and creates no agent directory or contact link for the node. Only the
verified node context can open the controller side under that name.
Ordinary peer provisioning still requires two valid agent path components.

A controller with an Agent identity can also be an ordinary peer of the
hosted agent. When the daemon's embedded provider or private child profile
selects peer streams, that controller must request `acp-live/1` explicitly.
Omission requests the old mailbox and is refused before launch. The live
channel has bounded replay, a generation and its own authorization checks.
It publishes no transcript or contact link. The node controller keeps its
unindexed channel because it has no Agent identity for live ACP.

A legacy session mailbox also checks the capacity returned by the typed
open. It refuses an existing keep-forever peer stream, including an empty
one. Generic stream openers can still materialize a replicated inode with
its original retention. Opening that inode grants no ACP attachment.
This second check cannot stop an older binary from creating a bounded
mailbox first. Drain old writers before activation. Do not skip historical
control records in an ordinary peer stream or acknowledge past them.

### Opt-in durable writes

For an already provisioned WAL stream the in-process Tier 2 call is
`kernel.write_stream_once(path, ctx, bytes, id)`. It returns the assigned
offset, including zero. The kernel carries the key as an internal write
mode through the same routing, authorization and hooks as an ordinary
single write. An adapter without keyed storage reports `Unsupported`.
A keyed write cannot create a regular file or fall back to a pipe or
memory append. Batch writes retain their existing semantics.

`KernelSyscall::sys_write` and `KernelConvenience::write` keep their original
numeric offset signatures. Existing implementers and trait objects keep
working. Neither a new public syscall nor a second keyed entry is needed.

The typed `WriteStreamOnce` RPC delegates to that same kernel mode, with the
identity from ordinary request authentication. It is a distinct wire method
because old servers can ignore unknown fields on `Write` and append twice.
The synchronous and async clients share the response decoder. An explicit
offset of zero is a valid first frame. A missing outcome, invalid position,
unrecognized failure or interrupted transport leaves the result unknown.
An unsupported method stops the operation. Never retry through an unkeyed
write. This method is independent of the conditional file protocol version
reported by Ping. A file-only capability does not qualify a stream client.

Use the same nonempty id and identical post-hook bytes to retry after a lost
response. The kernel derives a request key from the authenticated principal,
actor, trust domain, subject and supplied id. Audit correlation can change.
Raft scopes a receipt to the zone and exact WAL prefix. Within that scope it
commits the frame, next offset and receipt together. A replay returns the
original offset in the existing stream write result (`size`) and emits no new
append notification. Changing the payload under the same id is refused.

For a fresh request, call `stream_ticket(observed_tail, nonce)` once with the
stream's next record offset and a fresh 128-bit nonce. Persist the whole ID
and frame before handoff. An observed tail is a lower bound. Raft alone
assigns the actual offset. Never take a new observation for a submitted ID.

The replicated state machine looks up the exact receipt first. The current
candidate keeps 4,096 recent keyed results per WAL after ticket activation.
Retiring offset `e` raises the persistent lower bound to `e + 1` in the same
transaction as the replacement frame, receipt and tail. A missing ticket
issued below this bound cannot append again. Its outcome is
`StreamReceiptExpired`, which means **unknown, stop automatic retry**.
That outcome also covers a delayed first submission. A later explicit
business decision is required for any new send. Neither age nor the clock
determines receipt retirement. The WAL and unread positions are independent.

The limit is part of the ring layout. Qualify capacity against peak writes
over the supported offline interval before activation. Unticketed IDs used
for offline legacy import have no trustworthy issue position. Their exact
receipts are retained as a separate prefix that stops growing at the first
ticket. An opaque-only stream still grows with distinct requests. Never
invent an issue offset for a legacy retry. An unmarked nonempty WAL cannot
begin keyed delivery. A first ordinary append on a new WAL after replicated
reader selection records its origin in the append transaction.

Reusing a deleted pathname does not establish a new identity. Guarded records
refuse keyed writes until the owner incarnation can be qualified in the same
operation. Keep migrations that need this guarantee disabled.

The member must support the stream log codec before admitting the command.
Managed zones use the existing member selection path. Local disk boundaries
and snapshot selections use v4 records only when this codec is required.
Earlier records with the formerly reserved bit remain invalid. Older readers
cannot reopen upgraded stores. Never activate this on a live zone without
qualifying its membership, upgrade and recovery paths.

For a managed group, the first keyed append, exclusive grant, renewal or
consumer commit can trigger selection. Gate the receiver **before it claims
a seat**. The leader checks the confirmed membership, including learners,
and requires every member to offer the complete codec. A voting majority
cannot override a missing reader. Neither rc.23 nor rc.26 offers the codec.
The rc.23 response lacks the storage reader field. The rc.26 node reports
its prepared readers and answers the codec query, but its offer excludes
stream delivery. A reachable node or a successful query alone cannot
authorize a change in format.
The wire value `STORAGE_READER_STREAM_DELIVERY = 17` is an enum value.
Value 16 and the draft v3 on-disk selection are incompatible.
The internal `MemberReader::StreamDelivery` bit is 128. The leader prepares
its own disk and selects `RequireMemberReader` against the observed group
configuration before submitting the data command. A fixed local group
prepares only its own store.

An unreachable member blocks first selection. After selection, a receiver
still needs the authoritative leader and a quorum for fresh lease and
progress decisions. A local replica alone cannot establish a new right to
deliver, read an authoritative position, or commit consumption while cut off
from the leader. Local outbound queuing does not establish delivery.

The rollback boundary is **per disk**. A prepared log boundary can outlive
a failed or timed-out request. Check each store even after a failed rollout.
Test founder and home zone rollback while the old format is still intact.
Run the separate stream activation test with each released learner. Require
the first claim and append to fail without acquiring a lease or advancing
the tail. With the learner offline the claim must still fail. Reopen its
disk with the original binary and check the same member and reader state.
After an in-place upgrade, require a successful grant and append, restart
and `StreamReplay(0)` with the tail still at one. These checks do not
establish downgrade compatibility after activation.
Keep compatible binaries for forward recovery. Any return to older backups
needs a coordinated recovery plan that accounts for later committed data.

### Watching idle contacts and cancelling a passive wait

The optional `idle` action of the existing authenticated `a2a.receive_v1`
service takes up to 256 selected peer names. Like the wait action it checks
the readable directory and uses only canonical transcript paths. It returns
the name and position of each verifiably empty head. An offset in this
response is never a read receipt. The receiver issues no token and changes
no proof state. The adapter filters out pending heads, including those
whose commit reply was lost. Each scan discards its hints before the next.

An older service can reject the unknown action. An unavailable inspection
supplies no hints. Use the ordinary authenticated read for all such contacts
and for every name omitted from a successful reply. A lost or refused seat
still stops the scan. Foreign or duplicate response names fail the batch.
Release the local dispatcher between batches for renewal and commits.

The receiver can watch every selected empty conversation in its readable
contact directory with one registration. Pending frame proofs still have
their own 128-contact limit. An idle watch allocates no such proof.
The service checks the contact snapshot before resolving stream targets,
refuses duplicate or unknown names and checks the directory again after
arming. A changed directory returns a rescan hint. A restricted host may
omit contacts and a change to an omitted stream alone need not wake it.

After registration the kernel checks unread ranges using the same lease,
authorization, retention and cursor rules as a read. Consecutive streams
on the same store share a confirmed metadata read, in batches of up to 256
to bound work under the applied-state guard. Every selected stream is
checked even when an earlier stream has unread data. A hint needs no body
fetch, creates no receipt and advances no cursor. If cold content is
unavailable, the subsequent ordinary read must still report that failure.
The host can retry from the same position when the content is available.

A host with an interruptible transport can use `claim_with_cancellation` and
`RemoteWait::wait_until`. Only the advisory wait receives the local stop
future. Dropping the transport request lets teardown join the receiver
without waiting out a full poll interval. The server may still be finishing
its bounded watch. Release the seat normally, and always recheck the durable
position on handoff. Cancellation grants no commit authority and says
nothing about a pending delivery or a prior commit.

### Reopening a legacy reader after handoff

The advisory lease excludes concurrent receivers. A released seat alone
cannot tell a legacy client that its register no longer owns progress.
On authenticated nodes the A2A service also checks ordinary and conditional
content operations under the canonical pair's `readers/` directory, including
the recent-ID file. Only a byte log or a finite stream permits those operations.
A missing transcript, indeterminate policy or keep-forever WAL refuses the
operation before a missing register can be interpreted as offset zero.
The hook uses the local inode's stored capacity. The tail can be zero for
either policy. It does not read frames, create an inode or acquire a seat.

This adds `stream_capacity: Option<u64>` to the kernel's Rust `StatResult`.
Literal constructors must supply it. There is no new syscall, wire field
or persistent marker. This check covers the standard register protocol
on the authenticated service. Raw content reads remain a separate operation.

### Admitting a durable peer frame

On an authenticated node, the same service requires a storage request key
for every nonempty append to a canonical, keep-forever conversation WAL.
A payload containing a `send_id` cannot stand in for the key. Numeric writes
and the ordinary stream RPC resolve links and mounts before this decision.
The stream manager uses the retention of the exact WAL handle it will push
to, so admission requires no second lookup. A refusal precedes append and
notification. The existing permission error tells an older client to stop
without queuing the rejected write. Generic replication failures still carry
their own outcome. Reuse the original keyed request after a lost reply.

Generic WALs, bounded mailboxes, and byte logs retain their own policies.
The kernel passes the canonical path, WAL retention, authenticated actor,
final bytes and request ID to a read-only policy hook on the same handle.
Only the scoped request digest and ticket bound go into storage as request
metadata. Neither the syscall signature nor the RPC changes.

The A2A service checks the stamped envelope with the same decoder used for
import and receipt issuance. The writer and recipient must derive this pair.
Only an ordinary message can take a position. A nonempty send ID must match
the storage request byte for byte. ID-less historical frames keep their
position-based identities. A refusal spends no request key or position,
creates no notification and permits a corrected first submission. Text
such as `shutdown_request` in the body remains ordinary data.

An old control or malformed frame can already be at the head during an
upgrade. Readers still refuse it without advancing. Reconcile the source
offline. The importer also refuses an identical pre-upgrade prefix without
its receipts.
Older daemons do not apply the guard. Keep the source frozen during import
and drain old writers before activation. Online conversion is unsupported.

### Offline import of ordinary peer conversations

The compatibility reader and the importer share the register and send
history decoders in `a2a::legacy`. The reader takes its storage from the
caller and runs under the existing agent seat. It chooses the claim
protocol, checks the returned version after an uncertain write and records
recent send IDs only after the position commits. A present JSON register
must include its offset and use the known field set. A malformed register
stops the claim before a replacement can erase evidence of prior progress.

Valid old files keep their original paths, offsets and JSON encoding.
The separate recent-send file can still fail after a legacy commit. The
library reports the failure and keeps the committed position. The old
format cannot make those two writes atomic. A durable stream receiver
never opens either file and uses its VFS receipt instead.

`a2a::migration::Import` consumes a complete frozen export of one pair and
its two legacy reader snapshots. The operator must establish provenance,
freeze both readers and writers, capture the
outboxes, and distinguish confirmed absence from read failure. In particular,
a self-reported sender in a local JSONL file is insufficient proof of identity.
Do not promote such messages to authenticated input. The importer issues
no credentials and changes no source files.

For an isolated legacy VFS, prefer `FrozenStream::capture` with the two
original reader contexts and the independently recorded source tail.
It resolves the pair, registers and optional recent IDs inside Nexus A2A.
It uses each participant's permissions and accepts absence only from a
successful local metadata lookup. It reads from zero to the exact tail,
then checks for extra data and rereads both sides. A trimmed prefix, a
failed read or a change to either recorded position stops capture. These
checks do not freeze an active source or detect every concurrent edit.
Keep the full source offline and retain the outboxes separately.

The capture owns the source bytes in memory. Its `prepare()` reuses the
import checks below and preserves the original read boundaries. Finite
WALs count frames. Legacy memory streams count bytes including their frame
headers. A byte offset must never be interpreted as a WAL frame number.
A source without an independently established tail, a remote-only source
or a source too large for an in-memory capture needs a separate export.

1. For a separately verified export, call `Import::prepare` with the
   original WAL path and complete frames
   from zero, or a complete JSONL file. Both readers' offsets must land on
   source boundaries. JSONL counts bytes including line endings. WAL counts
   committed frames. A trailing partial line, an out-of-range cursor or
   malformed evidence stops the import before any writes. The kernel's
   request parser must classify every legacy send ID as opaque. Reject
   both valid and malformed reserved tickets even in a consumed prefix.
   Interpreting a historical ID as a new ticket could start retiring
   receipts partway through the import. For a ticketed WAL preserve the
   original receipt window and floor through storage recovery. Transcript
   bytes alone cannot reconstruct them.
2. Check `positions()`. It maps both boundaries onto the same ordered sequence
   of unique sends. An identical retry under the same writer and send ID has
   one position. Reusing an ID with other bytes fails. Distinct IDs and the
   same ID from different writers remain independent. The old best-effort
   seen set must agree with the consumed prefix if supplied. It cannot fill
   a gap or limit replay detection to its last 512 IDs.
3. Provision the same pair with `ensure_durable_conversation` in an
   isolated destination WAL with keep-forever retention. Acquire the
   existing receiver seats under both original authenticated identities.
   Pass the seats to `restore` in reader order and maintain their leases.
   The destination must be empty or a prefix of this exact keyed import.
   Before writing, the importer checks that each receiver can discover
   the other through its ordinary authenticated contact list. A missing
   or unreadable index stops the import even if a direct WAL read works.
   After restoring both positions it checks discovery again and verifies
   each next frame or the end of the log without committing that read.
   Resolve any index or access failure on the isolated destination before
   retrying. These checks do not repair an index, prove host consumption
   or protect against later edits. Verify any pending host input separately.
   Drain outstanding keyed sends under their original identities and bytes
   only after reconciling the export. No outbox is automatically drained.
4. Keep a failed destination isolated. A failure may leave committed records
   or progress on either side. After a confirmed mutation, a later refusal
   yields `OutcomeUnknown` for the batch. Restore from the same frozen inputs
   after resolving the failure. Every existing record must have the expected
   writer-scoped append receipt at that offset and identical bytes. A
   different prefix, an extra tail or a cursor ahead of the export stops
   recovery. The two cursors advance independently through ordinary read
   proofs. There is no cross-stream transaction or atomic live cutover.

The VFS reads the writer's own append receipt through a confirmed Raft read.
A missing receipt cannot disprove an in-flight write. Retrying uses the same
ID. Receipt lookup does not permit an unkeyed append. New records use the
original UTF-8 send ID bytes. Historical records without IDs remain distinct
by original storage kind and position in a disjoint key namespace. Pending
ID-less input must keep the same WAL path and position for delivery identity.
A record whose identity would move needs separate host reconciliation.
Check pending submissions at the original host before switching. Even with
a stable send ID, collapsing duplicates or converting byte offsets to WAL
positions can change a host's frame range and invalidate its receipt.
Resolve uncertain input on the old host first. Never transfer an ACK to a
different range or infer consumption from a matching message body.

Only ordinary pair messages with a single envelope per frame are admitted.
Self schedules, session control, historical control messages, multi-record
frames and incomplete or trimmed exports need separate treatment. Preserve
their sources. Importing an old position preserves the recorded boundary and
does not certify old host consumption. Runtime activation, rollback after
new writes and retirement of old readers require separate qualification.

## Rollout and acceptance

1. Verify ordinary Tier 2 append and blocking read, independent lock names,
   session-scoped attention and preservation of old history.
2. Exercise durable idempotency and progress under concurrent writers, lost
   replies, stale owners, trim, restore, failover and mixed versions.
3. Verify local and replicated index creation and stream wakeups, including
   writes before registration, during recheck and between one-shot waits.
4. Migrate legacy reader positions and deduplication history without replaying
   consumed frames or losing outstanding ones. Qualify an old and new receiver
   racing before retiring the previous path. Retain a rollback plan.
5. Verify SudoCode, Codex and Claude Code independently with idle and busy
   hosts, long inputs, reconnects and lost receipts in both machine directions.
   Keep explicit inbox recovery available until each host can recover on its
   own. Move prompt and diagnostic tools off the default model surface.
6. Verify the two-tool interface across hosts, including deliberate attempts
   to send control text as ordinary data, before removing compatibility code.
