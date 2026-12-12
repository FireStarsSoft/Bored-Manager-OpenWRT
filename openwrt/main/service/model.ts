/**
 * The model half: the router's interfaces and its DHCP leases, off `bm.agent
 * interfaces` and `bm.agent devices` instead of the shell sweep `fast.ts`
 * used to run and the `network.interface dump`/`dhcp.leases` it read.
 *
 * Two ubus calls rather than one large shell command, so there is no output
 * cap to overflow and nothing to back off from: each walk is bounded by
 * `agent/paging.ts` on its own (five hundred rows a page, ten pages a walk -
 * five thousand rows, the largest router this release is sized for), and a
 * walk that came back short says so through its own `capped`/`error` rather
 * than by overflowing a shell command's stdout. `fast.ts`'s dump cadence,
 * its retry back-off and its per-tick byte budget went with it - there is
 * nothing here for any of the three to protect against any more.
 */
import { agentDevicesAll, agentInterfacesAll, type AgentDeps } from '../agent'
import type { AgentRecords } from '../agent/contract'
import type { AgentCapability } from '../probe'
import type { IfaceState, Ipv4Address, Lease, RouterModel } from '../types'
import { noteError, reportHealth } from './health'
import { isCurrent, type SweepRuntime } from './runtime'

/**
 * Force the model half to walk on its next chance, regardless of
 * `MODEL_EVERY_MS` - a mutation, a reboot, or a manual Sweep all outrank the
 * pacing. Kept under its old name: what it forces moved from the interface
 * dump to this walk, the reason for forcing it did not.
 */
export function forceDumpNextTick(runtime: SweepRuntime): void {
  runtime.dumpNextTick = true
}

function deps(runtime: SweepRuntime, capability: AgentCapability): AgentDeps {
  return { ctx: runtime.ctx, capability: () => capability }
}

/**
 * `"a.b.c.d/nn"`, the shape `bm.agent interfaces` sends an address in
 * (`ctl/metrics.uc interfaces()`, `sprintf('%s/%d', ...)`) - `undefined` for
 * the empty string a WAN with no address answers, and for anything that does
 * not parse as one.
 */
function parseIpv4(text: string): Ipv4Address | undefined {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(text)
  if (!match) return undefined
  const mask = Number(match[2])
  if (!Number.isInteger(mask) || mask < 0 || mask > 32) return undefined
  return { addr: match[1]!, mask }
}

function ifaceFrom(row: AgentRecords.IfaceRow): IfaceState {
  return {
    name: row.name,
    proto: row.proto,
    // `mainDevice` is netifd's own device, uncollapsed - the port a PPPoE
    // session dials on, rather than the `pppoe-<name>` device its table shows
    // once the session is up - and it is what a pool is counted by
    // (`wanbind/pool.ts` `carrierMatches`). It is absent on an agent from
    // before contractRev 9, which every 2.6.0 agent predates: on one of
    // those, an up PPPoE WAN reads as its `pppoe-` device here and drops out
    // of its carrier's pool for as long as it stays up.
    device: typeof row.mainDevice === 'string' ? row.mainDevice : row.device,
    l3Device: row.l3Device,
    up: row.up,
    pending: row.pending,
    ipv4: parseIpv4(row.ipv4),
    uptimeSec: row.uptimeSec,
    errorCode: row.errorCode || undefined,
    ip4Table: row.table > 0 ? row.table : undefined
  }
}

/**
 * Every lease worth showing, with expiry moved onto this module's own clock.
 *
 * `clock` is `runtime.routerClock` - seeded from the bootstrap's own reading
 * of `bm.agent info` and kept fresh by the slow tick's (`service/reading.ts`)
 * - so a router that has answered either since it last restarted has one. A
 * lease whose remaining time has already run out on the router's own clock is
 * dropped rather than shown as expired: `bm.agent devices` is not filtered by
 * the router at all, so an old lease dnsmasq has not yet evicted would
 * otherwise sit in this table looking exactly like a current one.
 */
function buildLeases(
  rows: readonly AgentRecords.DeviceRow[],
  at: number,
  clock: SweepRuntime['routerClock']
): Lease[] {
  const out: Lease[] = []
  for (const row of rows) {
    const wan = row.wan || undefined
    if (row.expires === 0) {
      out.push({ host: row.host, mac: row.mac, ip: row.ip, wan, expires: 0 })
      continue
    }
    if (!clock) {
      // No clock at all - neither the bootstrap nor a slow tick has read one
      // yet. The raw router epoch is kept rather than compared against
      // anything: a router still waiting for NTP reports 1970, and treating
      // that as "expired" would drop every lease it is holding.
      out.push({ host: row.host, mac: row.mac, ip: row.ip, wan, expires: row.expires, expiresUnknown: true })
      continue
    }
    const routerNowSec = clock.routerSec + (at - clock.at) / 1_000
    const remaining = row.expires - routerNowSec
    if (remaining <= 0) continue
    out.push({ host: row.host, mac: row.mac, ip: row.ip, wan, expires: Math.floor(at / 1_000) + remaining })
  }
  return out
}

/**
 * The model half, on the ticks that want it (`poll.ts` `modelHalf`).
 *
 * A walk that fails keeps the previous half of the model rather than clearing
 * it - `runtime.latest?.ifaces`/`leases` - because a `bm.agent devices` call
 * that timed out is not the router saying it has no leases. Both walks
 * failing leaves `runtime.latest` exactly as it was: there is nothing new to
 * build a model out of, and an empty one would read as a router with nothing
 * connected to it.
 */
export async function sampleModel(
  runtime: SweepRuntime,
  generation: number,
  capability: AgentCapability,
  at: number
): Promise<void> {
  if (!isCurrent(runtime, generation)) return
  const callDeps = deps(runtime, capability)
  const [ifacesWalk, devicesWalk] = await Promise.all([
    agentInterfacesAll(callDeps),
    capability.apiVersion >= 4 ? null : agentDevicesAll(callDeps)
  ])
  if (!isCurrent(runtime, generation)) return

  const ifacesOk = ifacesWalk.ok && !ifacesWalk.capped && ifacesWalk.first?.read !== false
  const devicesOk = devicesWalk === null || (devicesWalk.ok && !devicesWalk.capped && devicesWalk.first?.read !== false)

  if (!ifacesOk && !devicesOk) {
    if (!runtime.dumpFailed) {
      runtime.dumpFailed = true
      const message = `interfaces/devices walk failed (${ifacesWalk.error ?? devicesWalk?.error ?? 'the agent did not answer'})`
      runtime.ctx.log(`openwrt: ${message}`)
      noteError(runtime, message)
      reportHealth(runtime)
    }
    return
  }

  if (!ifacesOk || !devicesOk) {
    if (!runtime.dumpFailed) {
      runtime.dumpFailed = true
      const half = ifacesOk ? 'devices' : 'interfaces'
      const reason = (ifacesOk ? devicesWalk?.error : ifacesWalk.error) ?? 'the agent did not answer'
      const message = `${half} walk failed (${reason}); keeping the last known ${ifacesOk ? 'leases' : 'interfaces'}`
      runtime.ctx.log(`openwrt: ${message}`)
      // This tick still updates the half that answered; no re-emit here, the
      // way `fast.ts`'s own unparseable-dump branch never re-emitted either.
      noteError(runtime, message)
    }
  } else {
    runtime.dumpFailed = false
  }

  if (runtime.routerClock === null && capability.clock) runtime.routerClock = capability.clock

  const sys = runtime.overview?.sys
  const model: RouterModel = {
    t: at,
    sys: sys
      ? { uptimeSec: sys.uptimeSec, load1: sys.load1, memTotal: sys.memTotal, memFree: sys.memFree }
      : { uptimeSec: 0, load1: 0, memTotal: 0, memFree: 0 },
    ifaces: ifacesOk ? ifacesWalk.rows.map(ifaceFrom) : (runtime.latest?.ifaces ?? []),
    leases: devicesOk && devicesWalk
      ? buildLeases(devicesWalk.rows, at, runtime.routerClock)
      : (runtime.latest?.leases ?? [])
  }
  runtime.latest = model
  runtime.dumpNextTick = false
}
