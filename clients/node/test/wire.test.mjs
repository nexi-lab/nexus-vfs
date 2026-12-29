// The service definition is built by parsing the proto in memory and handing
// the descriptor to proto-loader. Checking that the definition has the right
// shape is not enough — it can have every method and callable serializers and
// still not move bytes correctly — so exercise the serializers themselves.
//
// This does not reproduce the protobufjs 7.5.4 failure that motivated the
// version floor (that one survives a round-trip and only shows against a live
// server); it guards the narrower invariant it can actually assert offline.
import assert from 'node:assert/strict'
import test from 'node:test'

import * as grpc from '@grpc/grpc-js'
import * as protoLoader from '@grpc/proto-loader'
import protobuf from 'protobufjs'

import { VFS_PROTO } from '../dist/generated/proto.js'

function definition() {
  const root = protobuf.parse(VFS_PROTO, { keepCase: true }).root
  return protoLoader.fromJSON(root.toJSON(), {
    keepCase: true,
    longs: String,
    enums: String,
    defaults: true,
    oneofs: true,
  })
}

test('the Call RPC serializers round-trip', () => {
  const service = definition()['nexus.grpc.vfs.NexusVFSService']
  const call = service.Call

  assert.equal(call.path, '/nexus.grpc.vfs.NexusVFSService/Call')
  const wire = call.requestSerialize({
    method: 'get_mount_points',
    payload: Buffer.from('{"a":1}'),
    auth_token: 'tok',
  })
  assert.ok(wire.length > 0, 'the request serialized to nothing')

  const decoded = call.requestDeserialize(wire)
  assert.equal(decoded.method, 'get_mount_points')
  assert.equal(decoded.auth_token, 'tok')
  assert.equal(Buffer.from(decoded.payload).toString(), '{"a":1}')
})

test('a root peer lookup and a missing directory retain their wire presence', () => {
  const { Readdir } = definition()['nexus.grpc.vfs.NexusVFSService']
  const req = { path: '/books', from_peer: true }
  const roundTrip = value => Readdir.requestDeserialize(Readdir.requestSerialize(value))
  assert.equal(roundTrip(req)._native_relative_path, undefined)
  const root = roundTrip({ ...req, native_relative_path: '' })
  assert.equal(root._native_relative_path, 'native_relative_path')
  assert.equal(root.native_relative_path, '')

  const decode = value => Readdir.responseDeserialize(Readdir.responseSerialize(value))
  assert.equal(decode({ entries: [] }).native_directory, null)
  const receipt = { installation: Buffer.alloc(16, 3), revision: '9007199254740993', present: false }
  const observed = decode({ entries: [], native_directory: receipt }).native_directory
  assert.deepEqual(observed.installation, receipt.installation)
  assert.equal(observed.revision, receipt.revision)
  assert.equal(observed.present, false)
})

test('the typed content RPCs carry bytes intact', () => {
  const service = definition()['nexus.grpc.vfs.NexusVFSService']
  const bytes = Buffer.from([0x00, 0x01, 0xfe, 0xff, 0x80])

  const wire = service.Write.requestSerialize({
    path: '/f',
    content: bytes,
    auth_token: '',
  })
  const decoded = service.Write.requestDeserialize(wire)
  assert.equal(decoded.path, '/f')
  assert.deepEqual(Buffer.from(decoded.content), bytes)
})

test('a keyed stream append preserves its opaque id and distinguishes offset zero from failure', () => {
  const { WriteStreamOnce } = definition()['nexus.grpc.vfs.NexusVFSService']
  const request = {
    path: '/events',
    content: Buffer.from([0xff, 0x00, 0x41]),
    request_id: Buffer.from([0x00, 0x80, 0xff]),
  }
  const decoded = WriteStreamOnce.requestDeserialize(WriteStreamOnce.requestSerialize(request))
  assert.equal(decoded.path, request.path)
  assert.deepEqual(decoded.content, request.content)
  assert.deepEqual(decoded.request_id, request.request_id)

  const response = value => WriteStreamOnce.responseDeserialize(WriteStreamOnce.responseSerialize(value))
  for (const offset of ['0', '9007199254740993']) {
    const result = response({ offset })
    assert.equal(result.outcome, 'offset')
    assert.equal(result.offset, offset)
  }
  const unknown = response({ failure: { kind: 'UNKNOWN' } })
  assert.equal(unknown.outcome, 'failure')
  assert.equal(unknown.failure.kind, 'UNKNOWN')
  const expired = response({ receipt_expired: true })
  assert.equal(expired.outcome, 'receipt_expired')
  assert.equal(expired.receipt_expired, true)
  assert.equal(response({}).outcome, undefined)
})

test('the loaded package exposes the service constructor', () => {
  const pkg = grpc.loadPackageDefinition(definition())
  assert.equal(typeof pkg.nexus.grpc.vfs.NexusVFSService, 'function')
})

test('native permission updates preserve an explicit zero mode on the wire', () => {
  const service = definition()['nexus.grpc.vfs.NexusVFSService']
  for (const mode of [0, 0o600, 0o700]) {
    const decoded = service.Chmod.requestDeserialize(service.Chmod.requestSerialize({
      path: '/project/run.sh',
      mode,
      auth_token: 'owner-token',
    }))
    assert.equal(decoded.path, '/project/run.sh')
    assert.equal(decoded.mode, mode)
    assert.equal(decoded.auth_token, 'owner-token')
  }
})
