import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import test from 'node:test'
import { runtimePresence } from '../bin/runtime-presence.mjs'
import { NexusVfsClient } from '../dist/index.js'

const endpoint = process.env.NEXUS_ZONE_API_ENDPOINT
const tlsDir = process.env.NEXUS_ZONE_API_TLS_DIR

test('a live node reports a registered runtime and removes it after unregister', {
  skip: endpoint && tlsDir ? false : 'requires the isolated mTLS cluster',
}, async () => {
  const tls = { ca: join(tlsDir, 'ca.pem'), cert: join(tlsDir, 'node.pem'), key: join(tlsDir, 'node-key.pem') }
  const client = NexusVfsClient.withMtls(endpoint, tls)
  const agent = 'observer-' + randomUUID()
  const zone = 'root'
  const observe = async () => {
    const { nodes: [node] } = await runtimePresence({ endpoint, tls }, zone, [])
    assert.ok(node.registryId, node.error)
    return node.agents.find(row => row.agent === agent)
  }
  const call = async (method, payload) => JSON.parse(await client.call(method, JSON.stringify(payload), '')).result
  try {
    const instance = await call('agent_runtime_register_v1', {
      name: agent, registration_id: randomUUID(), connection_id: randomUUID(), zone_id: zone,
    })
    try {
      assert.deepEqual(await observe(), { agent, presence: 'online' })
    } finally {
      await call('agent_runtime_unregister_v1', { instance })
    }
    assert.equal(await observe(), undefined)
  } finally {
    client.close()
  }
})
