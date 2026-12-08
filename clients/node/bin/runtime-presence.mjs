import { NexusVfsClient } from '../dist/index.js'

// Read the responding Node's full zone scope. A partial or differently scoped
// inventory cannot establish what that Node observed for the requested zone.
function summarize(inventory, zone) {
  const scope = inventory?.scope
  if (inventory?.version !== 1 || scope?.zone_id !== zone || scope.complete !== true ||
      scope.owner_id !== null || typeof scope.registry_id !== 'string' || !scope.registry_id ||
      !Array.isArray(inventory.instances)) {
    throw new Error('Node did not return a complete all-owner inventory for the requested zone')
  }
  const agents = new Map()
  for (const row of inventory.instances) {
    if (row?.instance?.registry_id !== scope.registry_id || typeof row.agent_id !== 'string' ||
        !row.agent_id || !['online', 'unknown'].includes(row.presence)) {
      throw new Error('Node returned an invalid runtime observation')
    }
    if (agents.get(row.agent_id) !== 'online') agents.set(row.agent_id, row.presence)
  }
  return {
    registryId: scope.registry_id,
    agents: Array.from(agents.keys()).sort().map(agent => ({ agent, presence: agents.get(agent) })),
  }
}

async function observe(endpoint, tls, zone) {
  let client
  let reply
  try {
    client = NexusVfsClient.withMtls(endpoint, tls)
    reply = await client.call('agent_runtime_list_v1', JSON.stringify({ zone_id: zone }), '')
  } catch (error) {
    return { endpoint, observedAt: new Date().toISOString(), error: 'Runtime inventory request failed',
      ...(Number.isInteger(error.code) ? { code: error.code } : {}) }
  } finally {
    client?.close()
  }
  const observedAt = new Date().toISOString()
  try {
    return { endpoint, observedAt, ...summarize(JSON.parse(reply)?.result, zone) }
  } catch (error) {
    return { endpoint, observedAt, error: error instanceof SyntaxError ? 'Invalid runtime inventory JSON' : error.message }
  }
}

export async function runtimePresence(config, zone, peers) {
  if (!zone?.trim()) throw new Error('Supply the zone to observe')
  const endpoints = [...new Set([config.endpoint, ...peers])]
  const nodes = []
  for (let i = 0; i < endpoints.length; i += 4) {
    nodes.push(...await Promise.all(endpoints.slice(i, i + 4).map(endpoint => observe(endpoint, config.tls, zone))))
  }
  return { zone, nodes }
}
