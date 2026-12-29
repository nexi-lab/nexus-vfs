# A2A receiver and stream contract

This document specifies the target and the checks required to retire legacy
behaviour. The presence of a type or a local test does not qualify a deployed
node, a remote client or a host adapter.

## Public surface

SudoCode, Codex and Claude Code should expose the same two A2A model tools.

* `agent_list()` returns entries with `name`, optional `description` and
  `active`. A complete presence read determines activity. On incomplete discovery
  report the failure explicitly. Never map a failed directory read to offline.
  Listing is read-only. It neither drains queued send results nor polls attention.
  Use the exact address accepted by `send` as the returned name. In particular,
  a subagent display name is not necessarily a unique routing address. Resolve
  collisions before exposing the row. A selected UI may filter by activity.
* `send(to, message)` submits ordinary asynchronous input. Delivery can wake a
  host. Message text cannot grant permissions, cancel work or stop a receiver.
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

The existing `runtime_directory.presence_v1` accepts `require_complete: true`.
Strict discovery checks the routes against the local Raft membership view,
including learners. It excludes witnesses from the fan-out and requires a
distinct registry response for each content endpoint within the existing
shared deadline. An unavailable roster, missing reply, duplicate registry
or observed change in the endpoint set fails discovery. This is an observation
across hosts with independently changing state. It cannot prove delivery or
prevent a host exiting after its reply. Omitting the field preserves the
legacy best-effort result. Upgrade the answering node before requiring strict
discovery. Old nodes deny unknown fields.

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
segments. Cold storage still bounds the hot working set. Its disk use and
the request index grow with history, so budget for both before enabling
delivery. Offline participants may have no recorded position yet. Trimming
based on byte count or only on known positions could lose their first frame.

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
Before renewing, reading or committing, the kernel checks the authenticated
principal and read access to that resource again. It requires the original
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
presentation and confirmation. Poll `head(peer, timeout_ms)` for an
observed position and optional bytes. A repeated request for pending input
uses the same frame. After durable host acceptance call `commit(peer,
position)`. The position correlates the local offer. A mismatched or absent
offer cannot submit a commit. The service accepts only an opaque proof.
If the response is lost, the next scan first reconciles that exact proof.
A failed renewal or server refusal retires the local dispatcher. A retained
frame alone cannot renew it.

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

### Opt-in durable writes

For an already provisioned WAL stream the in-process Tier 2 call is
`kernel.write(path, ctx, bytes, WriteMode::StreamOnce(id))`. Tier 1 accepts
the same mode on `KernelSyscall::sys_write`. The existing numeric offset form
continues to perform an ordinary write. A keyed write cannot create a regular
file or fall back to an ordinary pipe or memory append. Batch writes retain
their existing semantics.

The generic write mode preserves numeric call sites. Rust implementers of
the two traits must update overrides and account for the generic method
before using trait objects. This is a source compatibility change.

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
cannot override a missing reader. A released rc.23 member cannot offer it.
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
An ordinary-stream rollback with the old format intact is independent of
the new-format test. The latter exercises first claim and append refusal
with an rc.23 learner, refusal while offline, reopening the old disk with
rc.23, an in-place upgrade, a successful grant and append, restart and
`StreamReplay(0)` without an extra frame. It does not establish downgrade
compatibility after activation.
Keep compatible binaries for forward recovery. Any return to older backups
needs a coordinated recovery plan that accounts for later committed data.

### Watching idle contacts and cancelling a passive wait

The receiver can watch every selected empty conversation in its readable
contact directory with one registration. Pending frame proofs still have
their own 128-contact limit. An idle watch allocates no such proof.
The service checks the contact snapshot before resolving stream targets,
refuses duplicate or unknown names and checks the directory again after
arming. A changed directory returns a rescan hint. A restricted host may
omit contacts and a change to an omitted stream alone need not wake it.

A host with an interruptible transport can use `claim_with_cancellation` and
`RemoteWait::wait_until`. Only the advisory wait receives the local stop
future. Dropping the transport request lets teardown join the receiver
without waiting out a full poll interval. The server may still be finishing
its bounded watch. Release the seat normally, and always recheck the durable
position on handoff. Cancellation grants no commit authority and says
nothing about a pending delivery or a prior commit.

### Offline import of ordinary peer conversations

`a2a::migration::Import` consumes a complete frozen export of one pair and
its two legacy reader snapshots. The caller supplies the exact source bytes.
It must establish provenance, freeze both readers and writers, capture the
outboxes, and distinguish confirmed absence from read failure. In particular,
a self-reported sender in a local JSONL file is insufficient proof of identity.
Do not promote such messages to authenticated input. The importer never
reads a production directory, issues credentials or changes source files.

1. Call `Import::prepare` with the original WAL path and complete frames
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
   Verify the resulting tail, both positions and any pending host input.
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
