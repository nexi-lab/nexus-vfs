/** Quorum-confirmed advisory lease occupancy at the responding leader's clock sample. */
export interface NexusLockOccupancy {
  endpoint: string
  zone: string
  observedAtUnixSecs: number
  locks: Array<{ key: string; unexpiredHolders: number }>
}

export interface LockOccupancyQuery {
  zone_id: string
  read_from_leader: true
  query: { get_lock_occupancy: { lock_ids: string[] } }
}

export interface LockOccupancyReply {
  success: boolean
  leader_address?: string
  error?: string
  result?: {
    success: boolean
    error?: string
    lock_occupancy_result?: { observed_at_unix_secs: string; unexpired_holders: number[] }
  }
}

export function occupancyQuery(zone: string, keys: readonly string[]): LockOccupancyQuery {
  if (!zone || keys.length < 1 || keys.length > 256 || keys.some(key => typeof key !== 'string' || !key)) {
    throw new Error('Supply a zone and 1 through 256 nonempty zone lock keys')
  }
  return { zone_id: zone, read_from_leader: true, query: { get_lock_occupancy: { lock_ids: [...keys] } } }
}

export function occupancyResult(endpoint: string, query: LockOccupancyQuery, reply: LockOccupancyReply): NexusLockOccupancy {
  if (!reply.success || !reply.result?.success) {
    throw new Error(reply.error || reply.result?.error || 'The zone leader could not confirm lock occupancy')
  }
  const row = reply.result.lock_occupancy_result
  const seconds = Number(row?.observed_at_unix_secs)
  const keys = query.query.get_lock_occupancy.lock_ids
  if (!row || !Number.isSafeInteger(seconds) || seconds <= 0 ||
      !Array.isArray(row.unexpired_holders) || row.unexpired_holders.length !== keys.length ||
      row.unexpired_holders.some(count => !Number.isInteger(count) || count < 0)) {
    throw new Error('The zone leader returned an incomplete lock occupancy observation')
  }
  return { endpoint, zone: query.zone_id, observedAtUnixSecs: seconds,
    locks: keys.map((key, i) => ({ key, unexpiredHolders: row.unexpired_holders[i]! })) }
}
