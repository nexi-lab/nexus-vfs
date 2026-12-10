# @nexus-ai-fs/vfs-client

Node client for the Nexus VFS gRPC service.

It is published from this repository so that the client and the server are
built from one service definition. `scripts/sync-proto.mjs` copies
`proto/nexus/grpc/vfs/vfs.proto` into the package at build time and the copy
is never committed, so there is exactly one editable `vfs.proto` in the tree
and no consumer can drift from it.

Pure JavaScript over [`@grpc/grpc-js`](https://www.npmjs.com/package/@grpc/grpc-js).
No native addon: installing needs no Rust toolchain, and an Electron consumer
needs no ABI rebuild per release.

Session transports retry transient reads, including a server timeout reported
as `CANCELLED`, from the same cursor and channel. Managed-runtime hosts can use
`isRetryableSessionReadError` to verify their execution identity before allowing
that retry. Closing the transport stops retries; failed writes retain their
uncertain delivery outcome.

## Installing

Published two ways by `.github/workflows/release.yml`:

Dispatch with `component=node-client` to publish the client independently.

- **npm** — `@nexus-ai-fs/vfs-client`, the same scope and registry as
  `@nexus-ai-fs/api-client`. Requires `NPM_TOKEN` on this repository; the job
  skips with a warning when it is absent.
- **Tencent COS** — a tarball at
  `https://sudowork-runtime-1309794936.cos.accelerate.myqcloud.com/nexus-vfs/clients/node/<version>/nexus-ai-fs-vfs-client-<version>.tgz`,
  the same bucket that already carries `nexusd-cluster` and the vault plugin.
  Needs no registry credentials, so a consumer can pin the URL directly:

  ```json
  "@nexus-ai-fs/vfs-client": "https://sudowork-runtime-1309794936.cos.accelerate.myqcloud.com/nexus-vfs/clients/node/0.3.0/nexus-ai-fs-vfs-client-0.3.0.tgz"
  ```

  Pin a version for a dependency. `.../clients/node/latest/nexus-ai-fs-vfs-client.tgz`
  is a stable name for whatever is current — for a drift check or a smoke test,
  not for a lockfile.

Both run on a tag and on `workflow_dispatch`.

## Usage

```ts
import { NexusVfsClient } from '@nexus-ai-fs/vfs-client'

// Plaintext, for a trusted-loopback `nexusd serve-local --no-tls`.
const client = new NexusVfsClient('127.0.0.1:2126')

await client.write('/notes/hello.txt', Buffer.from('hi'), authToken)
const bytes = await client.read('/notes/hello.txt', authToken)
const mounts = JSON.parse(await client.call('get_mount_points', '{}', authToken))

client.close()
```

`await client.batchStat(paths, authToken)` obtains metadata for several paths in
one existing `BatchStat` RPC. Its results keep request order, including duplicate
paths, and contain `null` for absent files. The server authorizes every requested
path before reading metadata. Transport and authorization failures reject the
whole call. `stat` and `batchStat` return the same metadata shape.

For a script on local reference storage, `await client.chmod('/project/run.sh',
0o700, authToken)` changes the native executable's permission bits. The call
requires write permission. Missing files, unsupported backends, and older
servers fail explicitly; a successful call does not create a second copy of
the mode in Nexus metadata. Permission bits range from `0` through `0o777`.

Directory cleanup uses the existing authorized Delete RPC:
`await client.delete('/project/skills', authToken, { recursive: true })`.
Omitting the option keeps deletion non-recursive. The server applies its
normal filesystem authorization and refuses protected paths.

Against an auth-on `nexusd-cluster`, which serves mutual TLS and rejects
plaintext clients:

```ts
const client = NexusVfsClient.withMtls('100.64.0.1:8443', {
  ca: '/etc/nexus/ca.pem',
  cert: '/etc/nexus/client.pem',
  key: '/etc/nexus/client-key.pem',
})
```

The certificate authenticates the *process*. Caller identity still rides the
per-request auth token, so every method takes one.

## API

| Method | Purpose |
| --- | --- |
| `new NexusVfsClient(endpoint, options?)` | Connect (plaintext unless `options.tls` is set). Lazy — dials on first RPC. |
| `NexusVfsClient.withMtls(endpoint, tls, options?)` | Connect with mutual TLS. `tls.serverName` defaults to `nexus-node`. |
| `call(method, payload, authToken)` | Generic dispatch with a JSON payload; returns the JSON response. |
| `callBinary(method, payload, authToken)` | Generic dispatch with raw bytes, for protobuf plugin methods (`password-vault.*`). |
| `read(path, authToken)` | Read a VFS path; returns raw bytes. |
| `readFromDevice(path, deviceId, authToken)` | Read a native file from the registered Node identified by its decimal member ID. Either endpoint can serve the request. |
| `batchReadFromDevice(items, deviceId, authToken)` | Read ordered `{path, offset?, length?}` ranges from one device. Offsets and lengths use unsigned decimal strings. Each result is a Buffer or a NexusVfsError. |
| `write(path, content, authToken)` | Write raw bytes to a VFS path. |
| `readVersioned(path, authToken)` | Read a coherent content/version snapshot, or `null` for an absent file. |
| `writeIfVersion(path, content, expectedVersion, authToken)` | Replace complete contents against an opaque token; `null` requires absence. Returns committed version or conflict. |
| `delete(path, authToken)` | Delete a VFS path. |
| `stat(path, authToken)` | Metadata for a path, or `null` when it does not exist. |
| `exists(path, authToken)` | Whether a path exists. Throws on any failure that is not a clean not-found. |
| `readdir(path, authToken)` | A directory's immediate children as `{ name, entryType }`. |
| `mkdir(path, authToken, { parents?, existOk? })` | Create a directory. |
| `ping(authToken)` | Liveness; resolves to the server's version string. |
| `serverInfo(authToken)` | Version, zone, uptime and paired conditional-content protocol support, from typed `Ping`. |
| `rotateTls(tls)` | Prepare a new mTLS channel; new calls use it while existing calls drain. |
| `maintainSessionCredential(credential, { validitySecs, renew })` | Renew a controller credential in memory for the client's lifetime. |
| `close()` | Stop renewal and cancel outstanding calls on every channel. |

`endpoint` accepts `host:port` or a `http(s)://` URL.

Filesystem operations are typed RPCs of their own — `Read`, `Write`, `Delete`,
`ReadVersioned`, `WriteIfVersion`, `Stat`, `Readdir`, `Mkdir`, `Rename`, `Setattr`, `Ping` — not names you pass to
`call()`. `call()` reaches the registry operations (`get_mount_points`,
`add_mount`, …) and `<service>.<method>` plugin dispatch; asking it for `mkdir`
or `readdir` answers `unknown Call method`. Use the methods above.

An RPC that fails in transport rejects with `gRPC <op> failed: <details>`. An
RPC that reaches the server but fails there rejects with the server's error
payload verbatim as its message. For a metadata visibility refusal, read
`NexusVfsError.visibility` (also available on `NexusRpcError`). A
`ReplicaBehind` read has `required_index` and `applied_index`. It can be
retried when the replica catches up. A `CommittedNotVisible` metadata write
has `applied_index` and, when reported by the authority, `committed_index`.
That step committed. Reconcile the enclosing operation before replaying it.
For a mailbox send, use the original message ID to check delivery.

A `ReadBarrierTimeout` means the server did not establish a current view
within the read deadline. A pure read can be issued again. This receipt
carries the reason alone. Indices in the other receipts are decimal strings. On the wire the object is
the JSON error envelope's `data` field (including `InspectTarget` and
`Mkdir`), or JSON bytes in the `nexus-visibility-bin` gRPC trailer on
`UNAVAILABLE` from `Stat` or `BatchStat`. Older servers and unrelated
failures can omit the detail.

The conditional pair exposes `NexusConditionalContentError.kind` and the
snapshot/replacement results defined in the
[conditional content contract](../../docs/conditional-content.md).

## Managed sessions

`NexusSessionTransport` (SDK 0.5.0+) carries complete ACP JSON-RPC objects in
`acp-mailbox/1` envelopes. Subprocess and co-host runs return the same
`session_endpoint` from `managed_agent.start_session_v1`. The legacy
`session_id` field in that call is a process handle; ACP's `sessionId` names the
persistent transcript.

```ts
import { NexusSessionTransport } from '@nexus-ai-fs/vfs-client'

const session = new NexusSessionTransport({
  client,
  endpoint: started.session_endpoint,
  authToken,
  onMessage(message) { dispatchAcp(message) },
  onClose(error) { rejectPendingRequests(error) },
})
session.start()
await session.send({jsonrpc: '2.0', id: 0, method: 'initialize',
  params: {protocolVersion: 1, clientCapabilities: {}}})
// Continue with session/new or session/load, then session/prompt.
// Reply to reverse permission/question requests using their original ID.
await session.close()
```

Keep the authenticated caller used for start on this connection. `onMessage`
must return promptly; waiting for a UI decision must not block cancellation.
Transient reads retry from the same cursor. Writes with an unknown outcome
close the channel without replaying a prompt. Daemon restart requires a new
start and channel generation, optionally resuming the durable transcript.
Old daemons without `session_endpoint` must fail visibly; do not fall back to
public fd streams. The SDK has no hosting-specific session transport.

## Controller credential renewal

`MintSessionAgent` always chooses a fresh controller subject. Use
`NexusZoneApiClient.renewSessionAgent(current, { validitySecs })` to preserve
an existing controller, including its mailbox participant. Renewal requires
the original session key and an allow-listed minter's mTLS identity. The issuer
derives the owner and subject from the certificate and rejects expired or
revoked credentials, stale proofs and longer lifetimes. It issues a fresh key
and serial without creating an authorization-store record.

```ts
const credential = await issuer.mintSessionAgent(ownerId, { validitySecs: 300 })
const client = NexusVfsClient.withMtls(endpoint, {
  ca: credential.caPem, cert: credential.certPem, key: credential.keyPem,
})
client.maintainSessionCredential(credential, {
  validitySecs: 300,
  renew: (current) => issuer.renewSessionAgent(current, { validitySecs: 300 }),
})
// The certificate proves the owner. Send an empty auth token.
await client.read('/agents/example/sessions/session-id', '')
client.close()
issuer.close()
```

Renewal starts before expiry and prepares the new connection before switching
calls. Pending reads remain on the original connection until completion.
Transient transport errors retry within the current certificate's lifetime;
a refusal, identity change or expired lease closes the client. The renewal
callback receives an `AbortSignal`, so an application can also cancel its
issuer RPC when the controller closes. These credentials and timers are never
persisted. This API requires an issuer implementing `RenewSessionAgent`;
older issuers fail visibly and cannot provide controller continuity.

## User runtime TLS identity

An allow-listed control plane can call
`issuer.mintUserRuntime(ownerId, { validitySecs: 300 })`. The returned agent
credential carries the signed owner, client/server TLS usage and a DNS SAN
from `userRuntimeServerName(ownerId)`. It has no node identity or CA authority.
The issuer bounds the lifetime to 300 seconds and accepts no caller-selected
server name. A gateway must verify this exact owner-derived name when it dials
the runtime; the Pod address may change without changing that identity.

`renewSessionAgent` preserves the signed owner, subject, TLS name and key
usage, while changing the key and serial. The same minter gate and revocation
checks apply. Server certificate rotation and trusted runtime placement remain
deployment responsibilities; `maintainSessionCredential` rotates client
channels and does not install or rotate a TLS server.

`createUserRuntimeCredentialBundle(ownerId, credential)` prepares the manifest
and PEM bytes accepted by `serve-user`. It validates the signed owner, key and
runtime capabilities and performs no filesystem I/O. Deliver `bundle.files`
into the runtime's memory-backed credential directory, then atomically replace
`bundle.manifestName` with `bundle.manifest`. Renewed credentials use distinct
generation filenames, so a reader sees one complete cert/key pair. Never put
these short-lived secrets in a durable volume or Kubernetes Secret. The bundle
contains public CA trust, not the issuer's signing key.

## Development

```bash
npm install
npm run build        # syncs the proto, then compiles
npm test             # offline unit tests
npm run check-proto  # CI guard: fails if the packaged proto is stale

NEXUS_VFS_ENDPOINT=127.0.0.1:2126 npm run test:live
NEXUS_ZONE_API_ENDPOINT=127.0.0.1:2126 NEXUS_ZONE_API_TLS_DIR=/data/tls npm run test:zone-api-live
```
