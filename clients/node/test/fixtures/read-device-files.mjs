import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { NexusVfsClient, NexusVfsError } from '@nexus-ai-fs/vfs-client'

const [bundle, left, leftId, right, rightId] = process.argv.slice(2)
const credential = JSON.parse(readFileSync(join(bundle, 'credential.json'), 'utf8'))
const tls = {
  ca: join(bundle, credential.ca),
  cert: join(bundle, credential.cert),
  key: join(bundle, credential.key),
  serverName: credential.server_name,
}
const path = '/agents/files/report'
for (const endpoint of [left, right]) {
  const client = NexusVfsClient.withMtls(endpoint, tls)
  try {
    for (const [id, expected] of [[leftId, 'red'], [rightId, 'blue']]) {
      assert.deepEqual(await client.readFromDevice(path, id, ''), Buffer.from(expected))
      const [tail, denied] = await client.batchReadFromDevice([
        { path, offset: '1' },
        { path: '/agents/files/private' },
      ], id, '')
      assert.deepEqual(tail, Buffer.from(expected.slice(1)))
      assert.ok(denied instanceof NexusVfsError)
    }
  } finally {
    client.close()
  }
}
