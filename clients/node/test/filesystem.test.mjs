import assert from 'node:assert/strict'
import test from 'node:test'
import * as grpc from '@grpc/grpc-js'
import { NexusRpcError, NexusVfsError } from '../dist/index.js'
import { fixture } from './helpers/vfs-fixture.mjs'

test('batch stat preserves the single-path metadata decoder, duplicates and missing positions', async () => {
  const requests = []
  const image = { found: true, path: '/project/a', size: '7', content_id: 'body',
    mime_type: 'text/plain', is_directory: false, entry_type: 0, mode: 0o600,
    version: 3, zone_id: 'project', created_at_ms: '123', modified_at_ms: '456',
    last_writer_address: 'node:2028', link_target: '', owner_id: 'owner' }
  const { client, close } = await fixture({
    stat(_call, reply) { reply(null, image) },
    batchStat(call, reply) {
      requests.push(call.request)
      reply(null, { results: call.request.paths.map(path => path === '/missing' ? { found: false } : image) })
    },
  })
  try {
    const paths = ['/project/a', '/missing', '/project/a']
    const single = await client.stat(paths[0], 'owner-token')
    const pending = client.batchStat(paths, 'owner-token')
    paths.push('/changed-after-send')
    assert.deepEqual(await pending, [single, null, single])
    assert.deepEqual(requests, [{ paths: paths.slice(0, 3), auth_token: 'owner-token', zone_id: '' }])
    assert.deepEqual(await client.batchStat([], 'owner-token'), [])
  } finally { await close() }
})

test('batch stat refuses incomplete responses and preserves whole-request authorization errors', async () => {
  const { client, close } = await fixture({ batchStat(call, reply) {
    if (call.request.auth_token !== 'owner-token') {
      reply({ code: grpc.status.PERMISSION_DENIED, details: 'Owner cannot read these paths' })
    } else reply(null, { results: [{ found: false }] })
  } })
  try {
    await assert.rejects(client.batchStat(['/a', '/b'], 'owner-token'), /incomplete positional response/)
    await assert.rejects(client.batchStat(['/a', '/b'], 'another-token'), /PERMISSION_DENIED/)
  } finally { await close() }
})

test('chmod sends native permissions and owner credentials through its typed RPC', async () => {
  const requests = []
  const { client, close } = await fixture({ chmod(call, reply) {
    requests.push(call.request)
    reply(null, { is_error: false })
  } })
  try {
    for (const mode of [0o700, 0]) await client.chmod('/project/run.sh', mode, 'owner-token')
    assert.deepEqual(requests, [0o700, 0].map(mode => ({ path: '/project/run.sh', mode, auth_token: 'owner-token' })))
    for (const mode of [-1, 0o4700, 1.5, NaN]) {
      await assert.rejects(client.chmod('/project/run.sh', mode, 'owner-token'), /permission bits/)
    }
    assert.equal(requests.length, 2)
  } finally { await close() }
})

test('an older daemon cannot silently acknowledge a chmod it never performed', async () => {
  const { client, close } = await fixture({})
  try {
    await assert.rejects(client.chmod('/project/run.sh', 0o700, ''), /UNIMPLEMENTED/)
  } finally { await close() }
})

test('directory deletion opts into the existing recursive RPC and preserves authorization failures', async () => {
  const requests = []
  const { client, close } = await fixture({ delete(call, reply) {
    requests.push(call.request)
    if (call.request.path === '/denied') reply({ code: grpc.status.PERMISSION_DENIED, details: 'Owner cannot delete this directory' })
    else reply(null, { success: true, is_error: false })
  } })
  try {
    await client.delete('/project/file', 'owner-token')
    await client.delete('/project/skills', 'owner-token', { recursive: true })
    assert.deepEqual(requests, [
      { path: '/project/file', auth_token: 'owner-token', recursive: false },
      { path: '/project/skills', auth_token: 'owner-token', recursive: true },
    ])
    await assert.rejects(client.delete('/denied', 'owner-token', { recursive: true }), /PERMISSION_DENIED/)
    assert.equal(requests[2].auth_token, 'owner-token')
  } finally { await close() }
})

test('metadata visibility survives both VFS error channels with lossless indices', async () => {
  const read = { reason: 'ReplicaBehind', required_index: '18446744073709551615', applied_index: '9' }
  const write = { reason: 'CommittedNotVisible', applied_index: '9' }
  const deadline = { reason: 'ReadBarrierTimeout' }
  const { client, close } = await fixture({
    stat(call, reply) {
      const metadata = new grpc.Metadata()
      if (call.request.path === '/lag') metadata.set('nexus-visibility-bin', Buffer.from(JSON.stringify(read)))
      if (call.request.path === '/deadline') metadata.set('nexus-visibility-bin', Buffer.from(JSON.stringify(deadline)))
      reply({ code: grpc.status.UNAVAILABLE, details: 'ReplicaBehind', metadata })
    },
    read(_call, reply) {
      reply(null, { is_error: true, error_payload: Buffer.from(JSON.stringify({ code: -32603, message: 'read expired', data: deadline })) })
    },
    mkdir(call, reply) {
      const data = call.request.path === '/commit' ? write : { ...write, applied_index: 9 }
      reply(null, { is_error: true, error_payload: Buffer.from(JSON.stringify({ code: -32603, message: 'committed', data })) })
    },
  })
  try {
    await assert.rejects(client.stat('/lag', ''), e => {
      assert.ok(e instanceof NexusRpcError)
      assert.equal(e.code, grpc.status.UNAVAILABLE)
      assert.deepEqual(e.visibility, read)
      return true
    })
    for (const request of [() => client.stat('/deadline', ''), () => client.read('/deadline', '')]) {
      await assert.rejects(request, e => {
        assert.ok(e instanceof NexusVfsError)
        assert.deepEqual(e.visibility, deadline)
        return true
      })
    }
    await assert.rejects(client.mkdir('/commit', ''), e => {
      assert.ok(e instanceof NexusVfsError)
      assert.deepEqual(e.visibility, write)
      return true
    })
    for (const call of [() => client.stat('/legacy', ''), () => client.mkdir('/malformed', '')]) {
      await assert.rejects(call, e => e instanceof NexusVfsError && e.visibility === undefined)
    }
  } finally { await close() }
})
