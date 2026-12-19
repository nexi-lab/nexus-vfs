/**
 * Official Node client for the Nexus VFS gRPC service.
 *
 * The service definition comes from this repository's own
 * `proto/nexus/grpc/vfs/vfs.proto`, which `scripts/sync-proto.mjs` compiles
 * into a module at build time, so a Node consumer and the server are
 * wire-compatible by construction rather than by convention. It is parsed from
 * memory rather than read at runtime: protobufjs resolves `fs` dynamically and
 * a bundler leaves that null, which is how a bundled consumer used to fail.
 *
 * Pure JavaScript over `@grpc/grpc-js` — no native addon, so consumers
 * need neither a Rust toolchain to install nor an ABI rebuild per Electron
 * release.
 */

import { occupancyQuery, occupancyResult, type LockOccupancyQuery, type LockOccupancyReply,
  type NexusLockOccupancy } from './lockOccupancy.js'
export type { NexusLockOccupancy } from './lockOccupancy.js'
import { readFileSync } from 'node:fs'
import { createHash, createPrivateKey, sign, X509Certificate } from 'node:crypto'
import { assertUserRuntimeCredential, userRuntimeServerName, type SessionCredential } from './credentials.js'
import {
  NexusConditionalContentError, decodeConditionalWrite, decodeVersionedContent,
  type NexusConditionalWriteResult, type NexusVersionedContent,
  type ReadVersionedResponse, type WriteIfVersionResponse,
} from './conditionalContent.js'

export { NexusConditionalContentError } from './conditionalContent.js'
export type { NexusConditionalWriteResult, NexusConditionalFailureKind, NexusVersionedContent } from './conditionalContent.js'

import {
  copyReplicaControlRequest, copyReplicaCsrRequest, decodeReplicaControlResponse, decodeReplicaCsrResponse,
  type NexusReplicaControlRequest, type NexusReplicaControlResponse, type NexusReplicaCsrRequest, type NexusReplicaCsrResponse,
} from './replica.js'
export type {
  NexusReplicaControlRequest, NexusReplicaControlResponse, NexusReplicaControlState,
  NexusReplicaCsrRequest, NexusReplicaCsrResponse, NexusReplicaCsrState,
} from './replica.js'

export { userRuntimeServerName, createUserRuntimeCredentialBundle } from './credentials.js'
export type { SessionCredential, UserRuntimeCredentialBundle } from './credentials.js'

export { SESSION_PROTOCOL, SessionCodec, NexusSessionTransport, isRetryableSessionReadError } from './session.js'
export type { NexusSessionEndpoint, SessionRpcMessage, NexusSessionTransportOptions } from './session.js'

import * as grpc from '@grpc/grpc-js'
import * as protoLoader from '@grpc/proto-loader'
import protobuf from 'protobufjs'

import {
  CORE_METADATA_PROTO,
  RAFT_COMMANDS_PROTO,
  RAFT_TRANSPORT_PROTO,
  VFS_PROTO,
} from './generated/proto.js'

/**
 * The DNS SAN every `nexusd-cluster` node certificate carries. An mTLS
 * client validates against this name rather than the dialed host/IP, so a
 * cluster reachable on several addresses still presents one identity.
 */
export const DEFAULT_CLUSTER_SERVER_NAME = 'nexus-node'

/** Default bound on how long a call waits for the channel to come up. */
export const DEFAULT_CONNECT_TIMEOUT_MS = 30_000

/**
 * Head-room added to a blocking read's own timeout when setting its RPC
 * deadline. The daemon answers a long poll with `timed_out` at `timeoutMs`;
 * the deadline only needs to outlast that answer's trip back, so this covers
 * scheduling and network jitter rather than the wait itself.
 */
export const BLOCKING_READ_DEADLINE_MARGIN_MS = 15_000

const PROTO_LOADER_OPTIONS: protoLoader.Options = {
  keepCase: true,
  longs: String,
  enums: String,
  defaults: true,
  oneofs: true,
}

/** Paths to the PEM material an mTLS connection needs. */
/**
 * TLS material, as bytes or as a path to read them from.
 *
 * Both forms exist because both are real: a long-lived identity is a file on
 * disk, while a credential from {@link NexusZoneApiClient.mintSessionAgent}
 * arrives as bytes and is deliberately never written down. One field per
 * artefact rather than a path-or-bytes pair, so there is no combination that
 * has to be rejected at runtime.
 */
export type NexusPem = Buffer | string

export interface NexusVfsTlsConfig {
  /** Cluster CA certificate that signed the server cert. */
  ca: NexusPem
  /** This client's certificate. */
  cert: NexusPem
  /** This client's private key. */
  key: NexusPem
  /** Server-cert SAN to validate. Defaults to {@link DEFAULT_CLUSTER_SERVER_NAME}. */
  serverName?: string
}

export interface NexusVfsClientOptions {
  /**
   * Largest response the client will accept, in bytes. Defaults to the
   * gRPC default of 4 MiB, matching the Rust client this replaces.
   */
  maxReceiveMessageBytes?: number
  /** When set, connect with mutual TLS instead of plaintext. */
  tls?: NexusVfsTlsConfig
  /**
   * How long a call may wait for the channel to come up, in milliseconds.
   * Calls queue rather than fail while the connection is being established --
   * the Rust client this replaces did the same, and callers dial a daemon they
   * have just spawned. Defaults to
   * {@link DEFAULT_CONNECT_TIMEOUT_MS}; the wait is bounded so an unreachable
   * server surfaces as DEADLINE_EXCEEDED instead of hanging.
   *
   * This bounds the wait for the channel, NOT the server's own processing: a
   * blocking `streamReadAt` sets its deadline from the poll it asked for. See
   * {@link blockingReadMarginMs}.
   */
  connectTimeoutMs?: number
  /**
   * Head-room added to a blocking read's `timeoutMs` when setting that call's
   * deadline. Defaults to {@link BLOCKING_READ_DEADLINE_MARGIN_MS}; lower it
   * in tests that need the deadline to expire quickly.
   */
  blockingReadMarginMs?: number
}

interface UnaryClient {
  Call: GrpcMethod<CallRequest, CallResponse>
  Read: GrpcMethod<ReadRequest, ReadResponse>
  ReadFromDevice: GrpcMethod<DeviceReadRequest, { results: ReadResponse[] }>
  Write: GrpcMethod<WriteRequest, WriteResponse>
  ReadVersioned: GrpcMethod<ReadRequest, ReadVersionedResponse>
  WriteIfVersion: GrpcMethod<WriteIfVersionRequest, WriteIfVersionResponse>
  Chmod: GrpcMethod<ChmodRequest, WriteResponse>
  Delete: GrpcMethod<DeleteRequest, DeleteResponse>
  Ping: GrpcMethod<PingRequest, PingResponse>
  Stat: GrpcMethod<StatRequest, StatResponse>
  BatchStat: GrpcMethod<BatchStatRequest, BatchStatResponse>
  Readdir: GrpcMethod<ReaddirRequest, ReaddirResponse>
  Mkdir: GrpcMethod<MkdirRequest, MkdirResponse>
  StreamReadAt: GrpcMethod<StreamReadAtRequest, StreamReadAtResponse>
  StreamWriteNowait: GrpcMethod<StreamWriteRequest, StreamWriteResponse>
  Lock: GrpcMethod<LockRequest, LockResponse>
  Unlock: GrpcMethod<UnlockRequest, UnlockResponse>
  Watch: GrpcMethod<WatchRequest, WatchResponse>
  close(): void
  getChannel(): grpc.Channel
}

type GrpcMethod<Req, Res> = (
  request: Req,
  metadata: grpc.Metadata,
  options: grpc.CallOptions,
  callback: (error: grpc.ServiceError | null, response: Res) => void,
) => grpc.ClientUnaryCall

interface CallRequest {
  method: string
  payload: Buffer
  auth_token: string
}
interface CallResponse {
  payload: Buffer
  is_error: boolean
}
interface ReadRequest {
  path: string
  auth_token: string
}
interface ReadResponse {
  content: Buffer
  is_error: boolean
  error_payload: Buffer
}
export interface NexusDeviceFile {
  path: string
  /** Unsigned decimal byte offsets and lengths preserve the entire wire range. */
  offset?: string
  length?: string
}
interface DeviceReadRequest {
  device_id: string
  auth_token: string
  items: NexusDeviceFile[]
}
interface WriteRequest {
  path: string
  content: Buffer
  auth_token: string
}
interface WriteIfVersionRequest extends WriteRequest {
  expected_version?: Buffer
}
interface WriteResponse {
  is_error: boolean
  error_payload: Buffer
}
interface ChmodRequest {
  path: string
  mode: number
  auth_token: string
}
interface DeleteRequest {
  path: string
  auth_token: string
  recursive: boolean
}
interface DeleteResponse {
  is_error: boolean
  error_payload: Buffer
}
interface PingRequest {
  auth_token: string
}
interface StatRequest {
  path: string
  auth_token: string
  zone_id: string
}
interface StatResponse {
  found: boolean
  path: string
  size: string
  content_id: string
  mime_type: string
  is_directory: boolean
  entry_type: number
  mode: number
  version: number
  zone_id: string
  created_at_ms?: string
  modified_at_ms?: string
  last_writer_address: string
  link_target: string
  owner_id: string
  is_error: boolean
  error_payload: Buffer
}
type BatchStatItem = Omit<StatResponse, 'is_error' | 'error_payload'>
interface BatchStatRequest {
  paths: string[]
  auth_token: string
  zone_id: string
}
interface BatchStatResponse {
  results: BatchStatItem[]
}
interface ReaddirRequest {
  path: string
  auth_token: string
  zone_id: string
}
interface ReaddirEntry {
  name: string
  entry_type: number
}
interface ReaddirResponse {
  entries: ReaddirEntry[]
  is_error: boolean
  error_payload: Buffer
}
interface MkdirRequest {
  path: string
  auth_token: string
  parents: boolean
  exist_ok: boolean
}
interface MkdirResponse {
  hit: boolean
  is_error: boolean
  error_payload: Buffer
}
interface StreamReadAtRequest {
  path: string
  offset: string
  blocking: boolean
  timeout_ms: string
  auth_token: string
}
interface StreamReadAtResponse {
  data: Buffer
  next_offset: string
  eof: boolean
  is_error: boolean
  error_payload: Buffer
  timed_out: boolean
}
interface LockRequest {
  path: string
  auth_token: string
  lock_id: string
  timeout_ms: string
}
interface LockResponse {
  acquired: boolean
  lock_id: string
  is_error: boolean
  error_payload: Buffer
}
interface UnlockRequest {
  path: string
  auth_token: string
  lock_id: string
  force: boolean
}
interface UnlockResponse {
  released: boolean
  is_error: boolean
  error_payload: Buffer
}
interface WatchRequest {
  path: string
  auth_token: string
  timeout_ms: string
}
interface WatchResponse {
  matched: boolean
  path: string
  event_type: string
  is_error: boolean
  error_payload: Buffer
}
interface StreamWriteRequest {
  path: string
  data: Buffer
  auth_token: string
}
interface StreamWriteResponse {
  offset: string
  is_error: boolean
  error_payload: Buffer
}

/** One non-blocking read from an IPC stream. */
export interface StreamReadResult {
  data: Buffer
  /** Where the next read should pick up. */
  nextOffset: string
  /** No data available right now. Not end of stream. */
  eof: boolean
  /**
   * A blocking read reached its timeout with no frame -- a normal long-poll
   * expiry, so re-read from the same offset. `eof` is also true for older
   * servers, which is why a reader that only checks `eof` still re-polls;
   * a real disconnect raises instead.
   */
  timedOut: boolean
}
/** Server identity and liveness, from the typed `Ping` RPC. */
/** One entry from {@link NexusVfsClient.readdir}. */
export interface NexusDirEntry {
  /** Child path, as the daemon reports it. */
  name: string
  /** `DT_*` code: 0 file, 1 dir, 2 mount, 4 stream. */
  entryType: number
}

/** Metadata from {@link NexusVfsClient.stat}. */
export interface NexusStat {
  path: string
  size: number
  contentId?: string
  mimeType?: string
  isDirectory: boolean
  entryType: number
  mode: number
  version: number
  zoneId?: string
  createdAtMs?: number
  modifiedAtMs?: number
  /** Origin node for federated content; powers cross-node fetch. */
  lastWriterAddress?: string
  linkTarget?: string
  ownerId?: string
}

/** Decode the common metadata image from single-path and vectored stat RPCs. */
function decodeStat(response: BatchStatItem): NexusStat | null {
  if (!response.found) return null
  return {
    path: response.path,
    size: Number(response.size ?? 0),
    contentId: response.content_id || undefined,
    mimeType: response.mime_type || undefined,
    isDirectory: response.is_directory,
    entryType: response.entry_type,
    mode: response.mode,
    version: response.version,
    zoneId: response.zone_id || undefined,
    createdAtMs: response.created_at_ms ? Number(response.created_at_ms) : undefined,
    modifiedAtMs: response.modified_at_ms ? Number(response.modified_at_ms) : undefined,
    lastWriterAddress: response.last_writer_address || undefined,
    linkTarget: response.link_target || undefined,
    ownerId: response.owner_id || undefined,
  }
}

export interface NexusServerInfo {
  version: string
  zone_id: string
  uptime_seconds: string
  /** Paired RPC protocol version; each path independently qualifies its storage. */
  conditional_content_version: number
}
type PingResponse = NexusServerInfo

let cachedServiceConstructor: grpc.ServiceClientConstructor | null = null

function serviceConstructor(): grpc.ServiceClientConstructor {
  if (!cachedServiceConstructor) {
    const root = protobuf.parse(VFS_PROTO, { keepCase: true }).root
    const definition = protoLoader.fromJSON(root.toJSON(), PROTO_LOADER_OPTIONS)
    const loaded = grpc.loadPackageDefinition(definition) as unknown as {
      nexus: { grpc: { vfs: { NexusVFSService: grpc.ServiceClientConstructor } } }
    }
    cachedServiceConstructor = loaded.nexus.grpc.vfs.NexusVFSService
  }
  return cachedServiceConstructor
}

let cachedZoneApiConstructor: grpc.ServiceClientConstructor | null = null

/**
 * The zone-api plane's service constructor.
 *
 * Unlike the VFS proto this one is a closure: `transport.proto` imports
 * `commands.proto`, which imports `core/metadata.proto`. protobufjs resolves
 * an import against what is already in the root, so all three parse into one
 * root, leaf first — parsing only the file that declares the service would
 * leave `RaftCommand` and its neighbours unresolvable.
 */
function zoneApiConstructor(): grpc.ServiceClientConstructor {
  if (!cachedZoneApiConstructor) {
    const root = new protobuf.Root()
    for (const source of [CORE_METADATA_PROTO, RAFT_COMMANDS_PROTO, RAFT_TRANSPORT_PROTO]) {
      protobuf.parse(source, root, { keepCase: true })
    }
    root.resolveAll()
    const definition = protoLoader.fromJSON(root.toJSON(), PROTO_LOADER_OPTIONS)
    const loaded = grpc.loadPackageDefinition(definition) as unknown as {
      nexus: { raft: { ZoneApiService: grpc.ServiceClientConstructor } }
    }
    cachedZoneApiConstructor = loaded.nexus.raft.ZoneApiService
  }
  return cachedZoneApiConstructor
}

/** Local visibility of a metadata step. Indices are decimal u64 strings. */
export type MetadataVisibility =
  | { reason: 'ReadBarrierTimeout' }
  | { reason: 'ReplicaBehind'; required_index: string; applied_index: string }
  | { reason: 'CommittedNotVisible'; committed_index?: string; applied_index: string }

export class NexusVfsError extends Error {
  constructor(message: string, readonly visibility?: MetadataVisibility) {
    super(message)
    this.name = 'NexusVfsError'
  }
}

function parseJson(bytes?: Buffer): unknown {
  if (!bytes?.length) return undefined
  try { return JSON.parse(bytes.toString('utf8')) } catch { return undefined }
}

function isUint64(n: unknown): n is string {
  return typeof n === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(n)
    && (n.length < 20 || n <= '18446744073709551615')
}

function visibilityFrom(value: unknown): MetadataVisibility | undefined {
  if (!value || typeof value !== 'object') return undefined
  const { reason, applied_index, required_index, committed_index } = value as Record<string, unknown>
  if (reason === 'ReadBarrierTimeout') return { reason }
  if (!isUint64(applied_index)) return undefined
  if (reason === 'ReplicaBehind' && isUint64(required_index)) return { reason, required_index, applied_index }
  if (reason === 'CommittedNotVisible') {
    if (committed_index === undefined) return { reason, applied_index }
    if (isUint64(committed_index)) return { reason, committed_index, applied_index }
  }
  return undefined
}

/**
 * A failed RPC, carrying the gRPC status as data.
 *
 * The status name is in the message for a human, but a caller deciding what
 * to do next reads {@link status}: matching the text means a server-supplied
 * detail that happens to contain a status name is misread as that status.
 */
export class NexusRpcError extends NexusVfsError {
  /** Numeric gRPC status code. */
  readonly code: number
  /** Status name, e.g. `DEADLINE_EXCEEDED`. */
  readonly status: string
  /** The operation label this client used, e.g. `stream read`. */
  readonly operation: string

  constructor(code: number, status: string, operation: string, detail: string, visibility?: MetadataVisibility) {
    super(`gRPC ${operation} failed: ${status}: ${detail}`, visibility)
    this.name = 'NexusRpcError'
    this.code = code
    this.status = status
    this.operation = operation
  }
}

/** Channel terms shared by every plane this package dials. */
interface Dialled {
  target: string
  credentials: grpc.ChannelCredentials
  channelOptions: grpc.ChannelOptions
  clientCertPem?: Buffer
  caPem?: Buffer
}

/**
 * Resolve the endpoint and TLS material once, so both planes dial a daemon on
 * identical terms and neither grows its own copy of the credential rules.
 */
function dial(endpoint: string, options: NexusVfsClientOptions): Dialled {
  const channelOptions: grpc.ChannelOptions = {}
  let credentials = grpc.credentials.createInsecure()
  let clientCertPem: Buffer | undefined
  let caPem: Buffer | undefined

  if (options.tls) {
    const serverName = options.tls.serverName ?? DEFAULT_CLUSTER_SERVER_NAME
    caPem = resolvePem(options.tls.ca, 'CA certificate')
    const keyPem = resolvePem(options.tls.key, 'client key')
    clientCertPem = resolvePem(options.tls.cert, 'client certificate')
    credentials = grpc.credentials.createSsl(
      caPem,
      keyPem,
      clientCertPem,
    )
    channelOptions['grpc.ssl_target_name_override'] = serverName
    channelOptions['grpc.default_authority'] = serverName
  }
  if (options.maxReceiveMessageBytes !== undefined) {
    channelOptions['grpc.max_receive_message_length'] = options.maxReceiveMessageBytes
  }

  return { target: toGrpcTarget(endpoint), credentials, channelOptions, clientCertPem, caPem }
}

/**
 * One unary call. Shared by every plane: the queue-while-connecting and
 * deadline rules are channel behaviour, not VFS behaviour.
 */
function invoke<Req, Res>(
  owner: object,
  method: GrpcMethod<Req, Res>,
  operation: string,
  request: Req,
  deadlineMs: number,
  calls?: Set<grpc.ClientUnaryCall>,
): Promise<Res> {
  return new Promise((resolve, reject) => {
    // Queue the call while the channel connects instead of failing fast:
    // callers dial a daemon they have just spawned, and grpc-js otherwise
    // rejects with an empty status before the first connection lands. In
    // grpc-js this is a Metadata flag, not a CallOption.
    const metadata = new grpc.Metadata({ waitForReady: true })
    const callOptions: grpc.CallOptions = { deadline: Date.now() + deadlineMs }
    let isCompleted = false
    let call: grpc.ClientUnaryCall | undefined
    call = method.call(owner, request, metadata, callOptions, (error, response) => {
      isCompleted = true
      if (call) calls?.delete(call)
      if (error) {
        const status = String(grpc.status[error.code] ?? error.code)
        const trailer = error.metadata?.get('nexus-visibility-bin')[0]
        const visibility = error.code === grpc.status.UNAVAILABLE && Buffer.isBuffer(trailer)
          ? visibilityFrom(parseJson(trailer)) : undefined
        reject(new NexusRpcError(error.code, status, operation, error.details || error.message, visibility))
        return
      }
      resolve(response)
    })
    if (!isCompleted) calls?.add(call)
  })
}

/** Prepare TLS without allowing a closed channel to reconnect. */
function waitForChannel(channel: grpc.Channel, deadline: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const check = (error?: Error) => {
      if (error) {
        reject(new NexusRpcError(grpc.status.DEADLINE_EXCEEDED, 'DEADLINE_EXCEEDED', 'rotate TLS', error.message))
        return
      }
      try {
        let state = channel.getConnectivityState(false)
        if (state === grpc.connectivityState.SHUTDOWN) {
          reject(new Error('nexus VFS channel closed during credential rotation'))
          return
        }
        channel.getConnectivityState(true)
        state = channel.getConnectivityState(false)
        if (state === grpc.connectivityState.READY) resolve()
        else channel.watchConnectivityState(state, deadline, check)
      } catch (failure) { reject(failure) }
    }
    check()
  })
}

/**
 * gRPC targets are `host:port`. Callers historically passed a URL because
 * the Rust client took a tonic endpoint, so accept both spellings.
 */
function toGrpcTarget(endpoint: string): string {
  return endpoint.replace(/^https?:\/\//, '').replace(/\/+$/, '')
}

/** An in-band VFS error: the RPC succeeded, the operation did not. */
function vfsError(payload: Buffer | undefined, operation: string): NexusVfsError {
  const detail = payload?.length ? payload.toString('utf8') : `gRPC ${operation} failed`
  const envelope = parseJson(payload)
  const visibility = envelope && typeof envelope === 'object' && 'data' in envelope
    ? visibilityFrom(envelope.data) : undefined
  return new NexusVfsError(detail, visibility)
}

function conditionalCallError(error: unknown, isWrite: boolean): NexusConditionalContentError {
  if (error instanceof NexusConditionalContentError) return error
  const kind = error instanceof NexusRpcError && error.code === grpc.status.UNIMPLEMENTED
    ? 'unsupported' : isWrite ? 'unknown' : 'failed'
  return new NexusConditionalContentError(kind, error instanceof Error ? error.message : String(error), error)
}

export class NexusVfsClient {
  /** The resolved `host:port` this client dials. */
  readonly target: string

  private client: UnaryClient
  private readonly options: NexusVfsClientOptions
  private readonly channels = new Map<UnaryClient, number>()
  private readonly calls = new Set<grpc.ClientUnaryCall>()
  private isClosed = false
  private isRotating = false
  private preparingChannel?: UnaryClient
  private stopCredentialRenewal?: () => void
  private readonly tlsServerName?: string
  private credentialFailure?: Error
  private readonly connectTimeoutMs: number
  private readonly blockingReadMarginMs: number

  /**
   * Connect to `endpoint`, plaintext by default — that is what the
   * trusted-loopback `serve-local` daemon (`--no-tls`) serves. Pass
   * `options.tls`, or use {@link withMtls}, for an auth-on cluster. The
   * connection is lazy: it is established on the first RPC.
   */
  constructor(endpoint: string, options: NexusVfsClientOptions = {}) {
    const Service = serviceConstructor()
    const { target, credentials, channelOptions } = dial(endpoint, options)

    this.connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS
    this.blockingReadMarginMs =
      options.blockingReadMarginMs ?? BLOCKING_READ_DEADLINE_MARGIN_MS
    this.target = target
    this.client = new Service(target, credentials, channelOptions) as unknown as UnaryClient
    this.options = { ...options, tls: undefined }
    this.tlsServerName = options.tls?.serverName
    this.channels.set(this.client, 0)
  }

  /**
   * Connect with mutual TLS, required to reach an auth-on production
   * `nexusd-cluster` (it rejects plaintext clients). A delegated certificate
   * carries its signed owner; send an empty auth token so a second credential
   * cannot override it.
   */
  static withMtls(
    endpoint: string,
    tls: NexusVfsTlsConfig,
    options: Omit<NexusVfsClientOptions, 'tls'> = {},
  ): NexusVfsClient {
    return new NexusVfsClient(endpoint, { ...options, tls })
  }

  /** Generic dispatch: method name, JSON payload, auth token; JSON back. */
  async call(method: string, payload: string, authToken: string): Promise<string> {
    const response = await this.callBinary(method, Buffer.from(payload, 'utf8'), authToken)
    return response.toString('utf8')
  }

  /**
   * Generic dispatch with raw bytes both ways, for plugin methods whose
   * wire format is protobuf rather than JSON (e.g. `password-vault.*`).
   */
  async callBinary(method: string, payload: Buffer, authToken: string): Promise<Buffer> {
    const response = await this.unary<CallRequest, CallResponse>('Call', 'call', {
      method,
      payload,
      auth_token: authToken,
    })
    if (response.is_error) throw vfsError(response.payload, 'call')
    return response.payload
  }

  /** Read a VFS path. Returns raw bytes. */
  async read(path: string, authToken: string): Promise<Buffer> {
    const response = await this.unary<ReadRequest, ReadResponse>('Read', 'read', {
      path,
      auth_token: authToken,
    })
    if (response.is_error) throw vfsError(response.error_payload, 'read')
    return response.content
  }

  /** Read the file exported by one registered data-zone member. */
  async readFromDevice(path: string, deviceId: string, authToken: string): Promise<Buffer> {
    const [result] = await this.batchReadFromDevice([{ path }], deviceId, authToken)
    if (result instanceof NexusVfsError) throw result
    return result!
  }

  /** Return one buffer or file error per input, in order. RPC errors reject the call. */
  async batchReadFromDevice(items: readonly NexusDeviceFile[], deviceId: string, authToken: string): Promise<(Buffer | NexusVfsError)[]> {
    if (!isUint64(deviceId) || deviceId === '0') throw new RangeError('deviceId must be a nonzero uint64 decimal string')
    const files = items.map(({ path, offset, length }) => {
      if ((offset !== undefined && !isUint64(offset)) || (length !== undefined && !isUint64(length))) {
        throw new RangeError('offset and length must be uint64 decimal strings')
      }
      return { path, offset, length }
    })
    const request = { device_id: deviceId, auth_token: authToken, items: files }
    const response = await this.unary<DeviceReadRequest, { results: ReadResponse[] }>('ReadFromDevice', 'read from device', request)
    const rows = response.results ?? []
    if (rows.length !== request.items.length) throw new Error('read from device returned an incomplete positional response')
    return rows.map(row => row.is_error ? vfsError(row.error_payload, 'read from device') : row.content)
  }

  /** Select one complete immutable file image and its associated opaque version. */
  async readVersioned(path: string, authToken: string): Promise<NexusVersionedContent | null> {
    try {
      return decodeVersionedContent(await this.unary<ReadRequest, ReadVersionedResponse>('ReadVersioned', 'read versioned', {
        path, auth_token: authToken,
      }))
    } catch (error) { throw conditionalCallError(error, false) }
  }

  /** Replace once against a snapshot token; null explicitly requires an absent file. */
  async writeIfVersion(path: string, content: Buffer, expectedVersion: Buffer | null, authToken: string): Promise<NexusConditionalWriteResult> {
    if (expectedVersion !== null && (!Buffer.isBuffer(expectedVersion) || !expectedVersion.length)) {
      throw new NexusConditionalContentError('failed', 'expected version must be a nonempty token or null')
    }
    try {
      return decodeConditionalWrite(await this.unary<WriteIfVersionRequest, WriteIfVersionResponse>('WriteIfVersion', 'write if version', {
        path, content, auth_token: authToken,
        ...(expectedVersion === null ? {} : { expected_version: expectedVersion }),
      }))
    } catch (error) { throw conditionalCallError(error, true) }
  }

  /** Write raw bytes to a VFS path. */
  async write(path: string, content: Buffer, authToken: string): Promise<void> {
    const response = await this.unary<WriteRequest, WriteResponse>('Write', 'write', {
      path,
      content,
      auth_token: authToken,
    })
    if (response.is_error) throw vfsError(response.error_payload, 'write')
  }

  /** Set native permissions on a local reference-backed file or directory. */
  async chmod(path: string, mode: number, authToken: string): Promise<void> {
    if (!Number.isInteger(mode) || mode < 0 || mode > 0o777) {
      throw new RangeError('mode must contain permission bits only (0000..0777)')
    }
    const response = await this.unary<ChmodRequest, WriteResponse>('Chmod', 'chmod', {
      path,
      mode,
      auth_token: authToken,
    })
    if (response.is_error) throw vfsError(response.error_payload, 'chmod')
  }

  /** Delete a VFS path; directory recursion requires an explicit option. */
  async delete(path: string, authToken: string, options: { recursive?: boolean } = {}): Promise<void> {
    const response = await this.unary<DeleteRequest, DeleteResponse>('Delete', 'delete', {
      path,
      auth_token: authToken,
      recursive: options.recursive ?? false,
    })
    if (response.is_error) throw vfsError(response.error_payload, 'delete')
  }

  /**
   * Metadata for a VFS path, or `null` when the path does not exist.
   *
   * `null` means the daemon answered and said "no such path" — every other
   * failure throws. Callers that collapse both into a boolean lose the
   * distinction that matters: a probe which cannot tell "absent" from
   * "the call failed" reports a healthy-looking `false` forever.
   */
  async stat(path: string, authToken: string): Promise<NexusStat | null> {
    const response = await this.unary<StatRequest, StatResponse>('Stat', 'stat', {
      path,
      auth_token: authToken,
      zone_id: '',
    })
    if (response.is_error) throw vfsError(response.error_payload, 'stat')
    return decodeStat(response)
  }

  /** Metadata in request order, with null for absent paths; any authorization failure throws. */
  async batchStat(paths: readonly string[], authToken: string): Promise<(NexusStat | null)[]> {
    const request = {
      paths: [...paths], auth_token: authToken, zone_id: '',
    }
    const response = await this.unary<BatchStatRequest, BatchStatResponse>('BatchStat', 'batch stat', request)
    const results = response.results ?? []
    if (results.length !== request.paths.length) {
      throw new Error('batch stat returned an incomplete positional response')
    }
    return results.map(decodeStat)
  }

  /**
   * Does the path exist? Throws on any failure that is not a clean
   * "not found" — see {@link stat}.
   */
  async exists(path: string, authToken: string): Promise<boolean> {
    return (await this.stat(path, authToken)) !== null
  }

  /** List a directory's immediate children. */
  async readdir(path: string, authToken: string): Promise<NexusDirEntry[]> {
    const response = await this.unary<ReaddirRequest, ReaddirResponse>('Readdir', 'readdir', {
      path,
      auth_token: authToken,
      zone_id: '',
    })
    if (response.is_error) throw vfsError(response.error_payload, 'readdir')
    return (response.entries ?? []).map((e) => ({ name: e.name, entryType: e.entry_type }))
  }

  /**
   * Create a directory. `parents` creates missing ancestors; `existOk`
   * makes an already-present directory a success rather than an error.
   */
  async mkdir(
    path: string,
    authToken: string,
    options: { parents?: boolean; existOk?: boolean } = {},
  ): Promise<void> {
    const response = await this.unary<MkdirRequest, MkdirResponse>('Mkdir', 'mkdir', {
      path,
      auth_token: authToken,
      parents: options.parents ?? false,
      exist_ok: options.existOk ?? false,
    })
    if (response.is_error) throw vfsError(response.error_payload, 'mkdir')
  }

  /**
   * Liveness check: the typed `Ping` RPC, which answers with the zone that
   * served the call — so a success names a live zone rather than proving a
   * socket accepted.
   *
   * This used to go through the generic `Call` surface, which does not carry
   * a `ping` method and never has: every call came back `unknown Call
   * method: ping`. Reach for `serverInfo` when you want the fields; this
   * returns the version string for callers that just want a heartbeat.
   */
  async ping(authToken: string): Promise<string> {
    const info = await this.serverInfo(authToken)
    return info.version
  }

  /**
   * Append bytes to an IPC stream. Does not wait for a reader.
   */
  async streamWrite(path: string, data: Buffer, authToken: string): Promise<void> {
    const response = await this.unary<StreamWriteRequest, StreamWriteResponse>(
      'StreamWriteNowait',
      'stream write',
      { path, data, auth_token: authToken },
    )
    if (response.is_error) throw vfsError(response.error_payload, 'stream write')
  }

  /**
   * Read from an IPC stream at `offset`. Non-blocking by default; pass
   * `blocking` with a `timeoutMs` to long-poll. A closed stream or an exited
   * writer raises -- that is the disconnect signal, distinct from `eof`.
   */
  async streamReadAt(
    path: string,
    offset: string,
    authToken: string,
    options: { blocking?: boolean; timeoutMs?: number } = {},
  ): Promise<StreamReadResult> {
    // A blocking read asks the daemon to hold the response for up to
    // `timeoutMs`, so the RPC must outlive the poll it just requested. Bounding
    // it by `connectTimeoutMs` instead made every long poll at or above that
    // value expire on the client first: the caller saw DEADLINE_EXCEEDED rather
    // than the daemon's own `timed_out` answer, and — because a throw from this
    // method is the stream-closed signal — reported a live writer as exited.
    const deadlineMs =
      options.blocking && options.timeoutMs
        ? options.timeoutMs + this.blockingReadMarginMs
        : undefined
    const response = await this.unary<StreamReadAtRequest, StreamReadAtResponse>(
      'StreamReadAt',
      'stream read',
      {
        path,
        offset,
        blocking: options.blocking ?? false,
        timeout_ms: String(options.timeoutMs ?? 0),
        auth_token: authToken,
      },
      deadlineMs,
    )
    if (response.is_error) throw vfsError(response.error_payload, 'stream read')
    return {
      data: response.data?.length ? response.data : Buffer.alloc(0),
      nextOffset: response.next_offset ?? offset,
      eof: response.eof ?? false,
      timedOut: response.timed_out ?? false,
    }
  }

  /**
   * Take the advisory lock on `path`. The kernel holds this path's lock as
   * Exclusive with a single holder, and leases it for `timeoutMs`, so a holder
   * that dies releases it without operator action.
   *
   * `acquired: false` is contention, not failure -- the caller backs off. Only
   * a throw means the call itself failed.
   */
  async lock(
    path: string,
    authToken: string,
    options: { lockId?: string; timeoutMs?: number } = {},
  ): Promise<{ acquired: boolean; lockId: string }> {
    const response = await this.unary<LockRequest, LockResponse>('Lock', 'lock', {
      path,
      auth_token: authToken,
      lock_id: options.lockId ?? '',
      timeout_ms: String(options.timeoutMs ?? 0),
    })
    if (response.is_error) throw vfsError(response.error_payload, 'lock')
    return { acquired: response.acquired ?? false, lockId: response.lock_id ?? '' }
  }

  /** Release a lock taken by `lock`. `force` drops it without owning `lockId`. */
  async unlock(
    path: string,
    authToken: string,
    options: { lockId?: string; force?: boolean } = {},
  ): Promise<boolean> {
    const response = await this.unary<UnlockRequest, UnlockResponse>('Unlock', 'unlock', {
      path,
      auth_token: authToken,
      lock_id: options.lockId ?? '',
      force: options.force ?? false,
    })
    if (response.is_error) throw vfsError(response.error_payload, 'unlock')
    return response.released ?? false
  }

  /**
   * Block until a file event matches `path`, inotify-shaped.
   *
   * `matched: false` means the wait expired with no event -- re-issue at the
   * same path to keep following. As with the blocking branch of
   * `streamReadAt`, the RPC deadline must outlive the wait the daemon was just
   * asked to hold, or the client expires first and a quiet-but-healthy watch
   * reads as a failure.
   */
  async watch(
    path: string,
    authToken: string,
    options: { timeoutMs?: number } = {},
  ): Promise<{ matched: boolean; path: string; eventType: string }> {
    const deadlineMs = options.timeoutMs
      ? options.timeoutMs + this.blockingReadMarginMs
      : undefined
    const response = await this.unary<WatchRequest, WatchResponse>(
      'Watch',
      'watch',
      { path, auth_token: authToken, timeout_ms: String(options.timeoutMs ?? 0) },
      deadlineMs,
    )
    if (response.is_error) throw vfsError(response.error_payload, 'watch')
    return {
      matched: response.matched ?? false,
      path: response.path ?? path,
      eventType: response.event_type ?? '',
    }
  }

  /** Server version, zone and uptime, from the typed `Ping` RPC. */
  async serverInfo(authToken: string): Promise<NexusServerInfo> {
    return this.unary<PingRequest, PingResponse>('Ping', 'ping', { auth_token: authToken })
  }

  /** Keep a controller credential current for this client's lifetime. */
  maintainSessionCredential(
    initial: SessionCredential,
    options: {
      validitySecs: number
      renew: (current: SessionCredential, signal: AbortSignal) => Promise<SessionCredential>
    },
  ): void {
    if (this.isClosed) throw new Error('nexus VFS client is closed')
    if (this.stopCredentialRenewal) throw new Error('session credential renewal is already active')
    if (!Number.isSafeInteger(options.validitySecs) || options.validitySecs <= 0) {
      throw new Error('session renewal requires a positive integer validity')
    }
    let current = initial
    let expiresAt = Date.parse(new X509Certificate(current.certPem).validTo)
    if (expiresAt <= Date.now()) throw new Error('session credential is already expired')
    const abort = new AbortController()
    let renewalTimer: ReturnType<typeof setTimeout> | undefined
    let expiryTimer: ReturnType<typeof setTimeout> | undefined
    this.stopCredentialRenewal = () => {
      abort.abort()
      clearTimeout(renewalTimer)
      clearTimeout(expiryTimer)
    }
    const armExpiry = () => {
      clearTimeout(expiryTimer)
      expiryTimer = setTimeout(() => {
        if (Date.now() >= expiresAt) {
          this.credentialFailure = new Error('session credential expired before renewal completed')
          this.close()
        }
        else armExpiry()
      }, Math.min(2_147_483_647, Math.max(0, expiresAt - Date.now())))
      expiryTimer.unref()
    }
    const schedule = (delay: number) => {
      renewalTimer = setTimeout(() => { void renew() }, delay)
      renewalTimer.unref()
    }
    const renew = async () => {
      try {
        const next = await options.renew(current, abort.signal)
        if (abort.signal.aborted) return
        validateRenewedCredential(current, next)
        await this.rotateTls({ ca: next.caPem, cert: next.certPem, key: next.keyPem, serverName: this.tlsServerName })
        if (abort.signal.aborted) return
        current = next
        expiresAt = Date.parse(new X509Certificate(current.certPem).validTo)
        armExpiry()
        schedule(Math.max(1, Math.min(expiresAt - Date.now(), options.validitySecs * 1000) * 2 / 3))
      } catch (error) {
        if (abort.signal.aborted) return
        if (error instanceof NexusRpcError
          && ['UNAVAILABLE', 'DEADLINE_EXCEEDED', 'RESOURCE_EXHAUSTED'].includes(error.status)
          && Date.now() < expiresAt) {
          schedule(Math.min(1000, expiresAt - Date.now()))
        } else {
          this.credentialFailure = error instanceof Error ? error : new Error(String(error))
          this.close()
        }
      }
    }
    armExpiry()
    schedule(Math.max(1, Math.min(expiresAt - Date.now(), options.validitySecs * 1000) * 2 / 3))
  }

  /** Prepare new credentials, then switch new calls while old calls drain. */
  async rotateTls(tls: NexusVfsTlsConfig): Promise<void> {
    if (this.isClosed) throw new Error('nexus VFS client is closed')
    if (this.isRotating) throw new Error('nexus VFS credential rotation is already in progress')
    this.isRotating = true
    let candidate: UnaryClient | undefined
    try {
      const Service = serviceConstructor()
      const { target, credentials, channelOptions } = dial(this.target, { ...this.options, tls })
      candidate = new Service(target, credentials, channelOptions) as unknown as UnaryClient
      this.preparingChannel = candidate
      const channel = candidate
      await waitForChannel(channel.getChannel(), Date.now() + this.connectTimeoutMs)
      if (this.isClosed) throw new Error('nexus VFS client closed during credential rotation')
      const previous = this.client
      this.client = channel
      this.channels.set(channel, 0)
      candidate = undefined
      if (this.channels.get(previous) === 0) {
        this.channels.delete(previous)
        previous.close()
      }
    } finally {
      candidate?.close()
      this.preparingChannel = undefined
      this.isRotating = false
    }
  }

  /** Close all channels, including calls still draining after rotation. */
  close(): void {
    this.isClosed = true
    this.preparingChannel?.close()
    this.stopCredentialRenewal?.()
    this.stopCredentialRenewal = undefined
    for (const call of this.calls) call.cancel()
    this.calls.clear()
    for (const channel of this.channels.keys()) channel.close()
    this.channels.clear()
  }

  private unary<Req, Res>(
    rpc: keyof UnaryClient,
    operation: string,
    request: Req,
    deadlineMs?: number,
  ): Promise<Res> {
    // `connectTimeoutMs` bounds how long a call waits for the channel, which is
    // the right bound for an RPC the server answers immediately. A call that
    // asks the server to hold the response needs its own, longer bound — see
    // the blocking branch of `streamReadAt`.
    if (this.isClosed) return Promise.reject(this.credentialFailure ?? new Error('nexus VFS client is closed'))
    const channel = this.client
    this.channels.set(channel, (this.channels.get(channel) ?? 0) + 1)
    return invoke<Req, Res>(
      channel,
      channel[rpc] as unknown as GrpcMethod<Req, Res>,
      operation,
      request,
      deadlineMs ?? this.connectTimeoutMs,
      this.calls,
    ).catch(error => {
      if (this.isClosed && this.credentialFailure) throw this.credentialFailure
      throw error
    }).finally(() => {
      const active = this.channels.get(channel)
      if (active === undefined) return
      if (active === 1 && channel !== this.client) {
        this.channels.delete(channel)
        channel.close()
      } else {
        this.channels.set(channel, active - 1)
      }
    })
  }
}

function validateRenewedCredential(previous: SessionCredential, next: SessionCredential): void {
  const certificate = new X509Certificate(next.certPem)
  const original = new X509Certificate(previous.certPem)
  const ca = new X509Certificate(previous.caPem)
  if (next.subjectId !== previous.subjectId
    || certificate.subjectAltName !== original.subjectAltName
    || JSON.stringify(certificate.keyUsage) !== JSON.stringify(original.keyUsage)
    || !new X509Certificate(next.caPem).raw.equals(ca.raw)
    || !certificate.verify(ca.publicKey)
    || !certificate.checkPrivateKey(createPrivateKey(next.keyPem))
    || Date.parse(certificate.validFrom) > Date.now()
    || Date.parse(certificate.validTo) <= Date.now()) {
    throw new Error('renew session agent returned inconsistent credentials')
  }
}

interface MintSessionAgentRequest {
  owner_id: string
  validity_secs: string
}
interface MintSessionAgentResponse {
  success: boolean
  error?: string
  agent_cert_pem: Buffer
  agent_key_pem: Buffer
  ca_pem: Buffer
  subject_id: string
}
interface RevokeAgentCertRequest {
  agent_cert_pem: Buffer
}
interface RenewSessionAgentRequest {
  agent_cert_pem: Buffer
  validity_secs: string
  issued_at_unix_ms: string
  proof: Buffer
}
interface RevokeAgentCertResponse {
  success: boolean
  error?: string
}

interface ZoneApiMethods {
  MintSessionAgent: GrpcMethod<MintSessionAgentRequest, MintSessionAgentResponse>
  MintUserRuntime: GrpcMethod<MintSessionAgentRequest, MintSessionAgentResponse>
  RenewSessionAgent: GrpcMethod<RenewSessionAgentRequest, MintSessionAgentResponse>
  RevokeAgentCert: GrpcMethod<RevokeAgentCertRequest, RevokeAgentCertResponse>
  close(): void
}

/**
 * The zone-api plane: session credentials and their revocation.
 *
 * Separate from the VFS client because it is a separate service with its own
 * authentication rule — these RPCs authenticate the caller by its mTLS
 * certificate and take no auth token, where every VFS call carries one. The
 * two planes share how they dial, not what they expose.
 *
 * The allow-list administration RPCs beside these are node-gated by design, so
 * they are deliberately absent: a client holding an agent certificate could
 * never call them.
 */
export class NexusZoneApiClient {
  /** The resolved `host:port` this client dials. */
  readonly target: string

  private readonly client: ZoneApiMethods
  private readonly connectTimeoutMs: number
  private readonly callerCertDer?: Buffer
  private readonly caPem?: Buffer
  private readonly calls = new Set<grpc.ClientUnaryCall>()

  constructor(endpoint: string, options: NexusVfsClientOptions = {}) {
    const Service = zoneApiConstructor()
    const { target, credentials, channelOptions, clientCertPem, caPem } = dial(endpoint, options)
    this.connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS
    this.target = target
    // Bind proofs to the same certificate bytes that built the TLS credentials.
    if (clientCertPem) this.callerCertDer = new X509Certificate(clientCertPem).raw
    this.caPem = caPem
    this.client = new Service(target, credentials, channelOptions) as unknown as ZoneApiMethods
  }

  /** Connect with mutual TLS, which an auth-on cluster requires. */
  static withMtls(
    endpoint: string,
    tls: NexusVfsTlsConfig,
    options: Omit<NexusVfsClientOptions, 'tls'> = {},
  ): NexusZoneApiClient {
    return new NexusZoneApiClient(endpoint, { ...options, tls })
  }

  /**
   * Mint a session credential bound to `ownerId`.
   *
   * The subject is not the caller's to choose: the daemon mints a fresh
   * `session-<uuid>` per call, so nobody can ask for a stable or a colliding
   * identity. The owner is signed in as a `nexus://owner/` SAN and read back
   * kernel-side as the operation's principal.
   *
   * Reachable with an agent certificate — that is the point: a front door
   * obtains an identity for a person without ever holding a node certificate,
   * which would carry admin and system privilege it has no use for. The caller
   * must be on the daemon's replicated allow-list, and a refusal is terse by
   * design, because a caller that learns why it was refused learns about the
   * list.
   *
   * The owner's truthfulness stays the caller's responsibility: this stops an
   * agent forging its OWN identity, it does not make the cluster an authority
   * on who a person is.
   */
  async mintSessionAgent(
    ownerId: string,
    options: { validitySecs: number },
  ): Promise<SessionCredential> {
    return this.mintOwnerCredential(this.client.MintSessionAgent, 'mint session agent', ownerId, options.validitySecs)
  }

  /** Issue a TLS runtime identity for one owner, valid for at most 300 seconds. */
  async mintUserRuntime(ownerId: string, options: { validitySecs: number }): Promise<SessionCredential> {
    userRuntimeServerName(ownerId)
    if (!Number.isSafeInteger(options.validitySecs) || options.validitySecs < 1 || options.validitySecs > 300) {
      throw new Error('user runtime validity must be between 1 and 300 seconds')
    }
    const credential = await this.mintOwnerCredential(this.client.MintUserRuntime, 'mint user runtime', ownerId, options.validitySecs)
    const ca = new X509Certificate(credential.caPem)
    if (!this.caPem || !ca.raw.equals(new X509Certificate(this.caPem).raw)) {
      throw new Error('mint user runtime returned inconsistent credentials')
    }
    assertUserRuntimeCredential(credential, ownerId, options.validitySecs)
    return credential
  }

  private async mintOwnerCredential(
    method: GrpcMethod<MintSessionAgentRequest, MintSessionAgentResponse>,
    operation: string,
    ownerId: string,
    validitySecs: number,
  ): Promise<SessionCredential> {
    const response = await invoke<MintSessionAgentRequest, MintSessionAgentResponse>(
      this.client,
      method,
      operation,
      { owner_id: ownerId, validity_secs: String(validitySecs) },
      this.connectTimeoutMs,
      this.calls,
    )
    if (!response.success) {
      throw new Error(`${operation} refused: ${response.error || 'no reason given'}`)
    }
    return {
      certPem: response.agent_cert_pem,
      keyPem: response.agent_key_pem,
      caPem: response.ca_pem,
      subjectId: response.subject_id,
    }
  }

  /** Renew the same signed owner and controller, proving the existing key. */
  async renewSessionAgent(
    credential: SessionCredential,
    options: { validitySecs: number },
  ): Promise<SessionCredential> {
    if (!this.callerCertDer) throw new Error('session renewal requires mTLS')
    if (!Number.isSafeInteger(options.validitySecs) || options.validitySecs <= 0) {
      throw new Error('session renewal requires a positive integer validity')
    }
    const previous = new X509Certificate(credential.certPem)
    const issuedAt = Date.now()
    const integers = Buffer.alloc(16)
    integers.writeBigUInt64BE(BigInt(options.validitySecs), 0)
    integers.writeBigUInt64BE(BigInt(issuedAt), 8)
    const message = Buffer.concat([
      Buffer.from('nexus/session-renewal/v1\0'),
      createHash('sha256').update(previous.raw).digest(),
      createHash('sha256').update(this.callerCertDer).digest(),
      integers,
    ])
    const response = await invoke<RenewSessionAgentRequest, MintSessionAgentResponse>(
      this.client, this.client.RenewSessionAgent, 'renew session agent',
      {
        agent_cert_pem: credential.certPem,
        validity_secs: String(options.validitySecs),
        issued_at_unix_ms: String(issuedAt),
        proof: sign('sha256', message, credential.keyPem),
      },
      this.connectTimeoutMs,
      this.calls,
    )
    if (!response.success) throw new Error(`renew session agent refused: ${response.error || 'no reason given'}`)
    const next = {
      certPem: response.agent_cert_pem, keyPem: response.agent_key_pem,
      caPem: response.ca_pem, subjectId: response.subject_id,
    }
    validateRenewedCredential(credential, next)
    return next
  }

  /**
   * Revoke a credential by handing back the certificate itself.
   *
   * A session credential is never written to disk, so there is no bundle to
   * read a serial out of — the holder is the one party that has it. The daemon
   * verifies the certificate chains to its own CA before recording anything.
   * Revocation lands on a CRL refresh, so it is eventually consistent.
   */
  async revokeAgentCert(certPem: Buffer): Promise<void> {
    const response = await invoke<RevokeAgentCertRequest, RevokeAgentCertResponse>(
      this.client,
      this.client.RevokeAgentCert,
      'revoke agent cert',
      { agent_cert_pem: certPem },
      this.connectTimeoutMs,
      this.calls,
    )
    if (!response.success) {
      throw new Error(`revoke agent cert failed: ${response.error || 'no reason given'}`)
    }
  }

  /** Close the underlying channel. */
  close(): void {
    for (const call of this.calls) call.cancel()
    this.calls.clear()
    this.client.close()
  }
}

interface SessionMinterResult { success: boolean; error?: string }
interface SessionMinterList extends SessionMinterResult { agent_ids: string[] }
interface NodeOperatorMethods {
  DiscoverZones: GrpcMethod<Record<string, never>, { zones: Array<{ zone_id: string; mount_path: string; target_subtree: string }> }>
  Query: GrpcMethod<LockOccupancyQuery, LockOccupancyReply>
  ListRegisteredAgents: GrpcMethod<Record<string, never>, { agent_names: string[] }>
  ControlReplicaV1: GrpcMethod<NexusReplicaControlRequest, unknown>
  IssueReplicaCsrV1: GrpcMethod<NexusReplicaCsrRequest, unknown>
  QueryReplicaCsrV1: GrpcMethod<NexusReplicaCsrRequest, unknown>
  AllowSessionMinter: GrpcMethod<{ agent_id: string }, SessionMinterResult>
  DenySessionMinter: GrpcMethod<{ agent_id: string }, SessionMinterResult & { was_present: boolean }>
  ListSessionMinters: GrpcMethod<Record<string, never>, SessionMinterList>
  close(): void
}

export class NexusOperatorOutcomeUnknown extends Error {
  readonly outcome = 'unknown' as const
  constructor(readonly mutationError?: unknown, readonly reconciliationError?: unknown) {
    super('session minter mutation outcome unknown; reconcile without resubmitting')
    this.name = 'NexusOperatorOutcomeUnknown'
  }
}

/** Node administration, deliberately separate from the agent-facing client.
 * The daemon authenticates and authorizes every request; this JS type grants
 * no authority. Keep its Node credential in the deployment operator, not Moss.
 */
export class NexusNodeOperatorClient {
  readonly target: string
  private readonly client: NodeOperatorMethods
  private readonly connection: Dialled
  private readonly timeout: number
  private readonly calls = new Set<grpc.ClientUnaryCall>()
  private closed = false

  constructor(endpoint: string, tls: NexusVfsTlsConfig, options: Omit<NexusVfsClientOptions, 'tls'> = {}) {
    if (!tls) throw new Error('node administration requires explicit mTLS')
    this.connection = dial(endpoint, { ...options, tls })
    this.target = this.connection.target
    this.timeout = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS
    this.client = this.channel(this.target)
  }

  private channel(target: string): NodeOperatorMethods {
    const Service = zoneApiConstructor()
    return new Service(target, this.connection.credentials, this.connection.channelOptions) as unknown as NodeOperatorMethods
  }

  /** Observe a batch on one leader. A certified peer may redirect this read once. */
  async observeLockOccupancy(zone: string, keys: readonly string[]): Promise<NexusLockOccupancy> {
    this.open()
    const query = occupancyQuery(zone, keys)
    const deadline = Date.now() + this.timeout
    const read = (client: NodeOperatorMethods) =>
      invoke(client, client.Query, 'observe lock occupancy', query, Math.max(0, deadline - Date.now()), this.calls)
    const first = await read(this.client)
    if (first.success || !first.leader_address) return occupancyResult(this.target, query, first)

    this.open()
    // Membership advertises TCP endpoints. Never follow a resolver URI or a local socket.
    const target = toGrpcTarget(first.leader_address)
    if (!/^(?:[a-zA-Z0-9._-]+|\[[a-fA-F0-9:.]+\]):[0-9]+$/.test(target)) {
      throw new Error('The zone returned an invalid leader endpoint')
    }
    const leader = this.channel(target)
    try { return occupancyResult(target, query, await read(leader)) }
    finally { leader.close() }
  }

  private open(): void {
    if (this.closed) throw new Error('nexus node operator client is closed')
  }

  /** Submit exactly one native control request with its original JSON bytes.
   * Unknown, Refused and NotObserved remain native outcomes. The controller
   * retains the original request and chooses its corresponding readback.
   */
  async controlReplica(request: NexusReplicaControlRequest): Promise<NexusReplicaControlResponse> {
    this.open()
    const original = copyReplicaControlRequest(request)
    const response = await invoke(this.client, this.client.ControlReplicaV1, 'control replica', original,
      this.timeout, this.calls)
    return decodeReplicaControlResponse(response)
  }

  /** One CSR issuance attempt. Preserve this request for queryReplicaCsr when
   * the response is uncertain, including its holder proof and operation IDs.
   */
  async issueReplicaCsr(request: NexusReplicaCsrRequest): Promise<NexusReplicaCsrResponse> {
    this.open()
    const original = copyReplicaCsrRequest(request)
    const response = await invoke(this.client, this.client.IssueReplicaCsrV1, 'issue replica CSR', original,
      this.timeout, this.calls)
    return decodeReplicaCsrResponse(response)
  }

  /** Read back the original CSR operation through current native authorization. */
  async queryReplicaCsr(request: NexusReplicaCsrRequest): Promise<NexusReplicaCsrResponse> {
    this.open()
    const original = copyReplicaCsrRequest(request)
    const response = await invoke(this.client, this.client.QueryReplicaCsrV1, 'query replica CSR', original,
      this.timeout, this.calls)
    return decodeReplicaCsrResponse(response)
  }

  /** Permanent names at one control-zone ReadIndex. RPC failures leave the roster unknown. */
  async listRegisteredAgents(): Promise<string[]> {
    this.open()
    const reply = await invoke(this.client, this.client.ListRegisteredAgents, 'list registered agents',
      {}, this.timeout, this.calls)
    return reply.agent_names
  }

  /** Federation mounts published by this endpoint's own root namespace. */
  async listZoneMounts(): Promise<Array<{ zone: string; mountPath: string; targetSubtree: string }>> {
    this.open()
    const reply = await invoke(this.client, this.client.DiscoverZones, 'list zone mounts', {}, this.timeout, this.calls)
    return reply.zones.map(row => ({ zone: row.zone_id, mountPath: row.mount_path, targetSubtree: row.target_subtree || '/' }))
  }

  async listSessionMinters(): Promise<string[]> {
    this.open()
    const result = await invoke(this.client, this.client.ListSessionMinters, 'list session minters', {}, this.timeout, this.calls)
    if (!result.success) throw new Error(`list session minters failed: ${result.error || 'no reason given'}`)
    return result.agent_ids
  }

  /** One mutation attempt; errors do not prove that the grant was not applied. */
  async allowSessionMinter(agentId: string): Promise<void> {
    this.open()
    if (!agentId) throw new Error('session minter agent id must not be empty')
    const result = await invoke(this.client, this.client.AllowSessionMinter, 'allow session minter', { agent_id: agentId }, this.timeout, this.calls)
    if (!result.success) throw new Error(`allow session minter failed: ${result.error || 'no reason given'}`)
  }

  async denySessionMinter(agentId: string): Promise<boolean> {
    this.open()
    if (!agentId) throw new Error('session minter agent id must not be empty')
    const result = await invoke(this.client, this.client.DenySessionMinter, 'deny session minter', { agent_id: agentId }, this.timeout, this.calls)
    if (!result.success) throw new Error(`deny session minter failed: ${result.error || 'no reason given'}`)
    return result.was_present
  }

  /** Reconcile by reading; never retry an ambiguous mutation. Presence proves
   * the current allow-list state, not which writer established it.
   */
  async ensureSessionMinter(agentId: string): Promise<{
    agentId: string; present: true; mutationSubmitted: boolean;
    mutationResponse: 'not-needed' | 'confirmed' | 'unknown'; automaticResend: false;
    mutationError?: { message: string; code?: number; status?: string }
  }> {
    if (!agentId) throw new Error('session minter agent id must not be empty')
    if ((await this.listSessionMinters()).includes(agentId)) {
      return { agentId, present: true, mutationSubmitted: false, mutationResponse: 'not-needed', automaticResend: false }
    }
    let mutationResponse: 'confirmed' | 'unknown' = 'confirmed'
    let mutationError: { message: string; code?: number; status?: string } | undefined
    let mutationFailure: unknown
    try { await this.allowSessionMinter(agentId) } catch (error) {
      mutationFailure = error
      mutationResponse = 'unknown'
      mutationError = { message: error instanceof Error ? error.message : 'mutation response unavailable',
        ...(error instanceof NexusRpcError ? { code: error.code, status: error.status } : {}) }
    }
    // A read failure or a missing entry leaves the mutation outcome Unknown.
    let present: boolean
    try { present = (await this.listSessionMinters()).includes(agentId) }
    catch (error) { throw new NexusOperatorOutcomeUnknown(mutationFailure, error) }
    if (!present) throw new NexusOperatorOutcomeUnknown(mutationFailure)
    return { agentId, present: true, mutationSubmitted: true, mutationResponse, automaticResend: false,
      ...(mutationError ? { mutationError } : {}) }
  }

  close(): void {
    this.closed = true
    for (const call of this.calls) call.cancel()
    this.calls.clear()
    this.client.close()
  }
}

/**
 * Bytes pass through; a string is a path to read them from. A credential that
 * was minted in memory therefore needs no temporary file, which is what lets
 * `mintSessionAgent`'s promise that it never persists the key survive contact
 * with a caller that wants to dial as that session.
 */
function resolvePem(material: NexusPem, what: string): Buffer {
  if (Buffer.isBuffer(material)) return material
  try {
    return readFileSync(material)
  } catch (error) {
    throw new Error(`read nexus ${what} '${material}': ${(error as Error).message}`)
  }
}
