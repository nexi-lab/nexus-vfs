#!/usr/bin/env node
// Deployment operator only. No credential is passed to an application runtime.
import assert from 'node:assert/strict'
import { readFileSync, statSync } from 'node:fs'
import { NexusNodeOperatorClient, NexusOperatorOutcomeUnknown } from '../dist/index.js'
import { runtimePresence } from './runtime-presence.mjs'

const [operation, configFile, argument, ...peers] = process.argv.slice(2)
const operations = ['list-session-minters', 'ensure-session-minter', 'list-runtime-presence', 'list-registered-agents', 'observe-locks', 'list-zone-mounts']
assert(operations.includes(operation), 'Expected one of ' + operations.join(', '))
assert(configFile, 'Supply a private operator configuration file')
if (process.platform !== 'win32') {
  const metadata = statSync(configFile)
  assert.equal(metadata.uid, process.getuid(), 'Operator configuration must belong to the current user')
  assert.equal(metadata.mode & 0o077, 0, 'Operator configuration must be owner-only')
}
const config = JSON.parse(readFileSync(configFile, 'utf8'))
assert(typeof config.endpoint === 'string' && config.tls, 'Explicit endpoint and native Node mTLS are required')
let client
try {
  let result
  if (operation === 'list-runtime-presence') {
    result = await runtimePresence(config, argument, peers)
    if (result.nodes.some(node => node.error !== undefined)) process.exitCode = 1
  } else {
    client = new NexusNodeOperatorClient(config.endpoint, config.tls)
    if (operation === 'observe-locks') {
      result = await client.observeLockOccupancy(argument, peers)
    } else if (operation === 'list-zone-mounts') {
      if (argument !== undefined) throw new Error('list-zone-mounts takes only the operator configuration')
      result = { endpoint: config.endpoint, mounts: await client.listZoneMounts() }
    } else if (operation === 'list-registered-agents') {
      if (argument !== undefined) throw new Error('list-registered-agents takes only the operator configuration')
      result = { endpoint: config.endpoint, agentNames: await client.listRegisteredAgents() }
    } else if (operation === 'list-session-minters') {
      result = { agentIds: await client.listSessionMinters(), mutationSubmitted: false }
    } else {
      result = await client.ensureSessionMinter(argument)
    }
  }
  console.log(JSON.stringify(result))
} catch (error) {
  const diagnostic = value => value instanceof Error
    ? { message:value.message, ...(typeof value.code === 'number' ? { code:value.code,status:value.status } : {}) }
    : undefined
  console.error(JSON.stringify({ error:diagnostic(error), ...(error instanceof NexusOperatorOutcomeUnknown
    ? { outcome:'unknown',mutationError:diagnostic(error.mutationError),reconciliationError:diagnostic(error.reconciliationError) }
    : {}) }))
  process.exitCode = 1
} finally { client?.close() }
