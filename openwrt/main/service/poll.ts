/**
 * The collector's ubus road: one `bm.agent dashboard` a tick for the overview,
 * plus `bm.agent interfaces`/`devices` on the ticks that also want the
 * Devices table.
 *
 * From packages 2.6.0 the agent takes its own sample every five seconds while
 * somebody is watching, folds the interfaces, the pool and the binder into the
 * overview this module used to assemble by hand, and keeps the last sixty
 * points of it. So the fast tick stops being a shell command with seven
 * sections in it and becomes one ubus call that answers with the payload
 * already built - which is the whole of what 2.6.0 was for.
 *
 * WHAT THE DASHBOARD DOES NOT ANSWER. It carries the overview and the series;
 * it does not carry the lease table or the full interface list, and the
 * Devices table is built from both. Those live behind `bm.agent devices` and
 * `bm.agent interfaces`, which are lists rather than a payload - a page each,
 * walked by `service/model.ts sampleModel` - and only on the ticks where
 * somebody has the module open: an idle router pays one ubus call a tick and
 * nothing else, which is what the release promises.
 *
 * TWO CLOCKS, AND EVERY TIMESTAMP IS RE-STAMPED. The agent's sample time is
 * `bm.lib.clock.millis()`, which is the MONOTONIC clock - milliseconds since
 * the router booted, not since 1970. Passed through it would put the whole
 * History rail and every chart in this module at the start of that epoch, and
 * `sampleHistory` would archive points dated three hours after the router
 * booted for ever. What is comparable between the two machines is how long ago
 * something was, so each of the router's stamps is turned into an age against
 * its own sample and laid back on this clock.
 */
import { AGENT_OBJECT, objectCall, type AgentDeps } from '../agent'
import type { AgentRecords, AgentReplies } from '../agent/contract'
import { statusBadges } from '../badges'
import type { AgentCapability } from '../probe'
import type {
  OpenWrtOverview,
  OpenWrtOverviewCounts,
  OverviewIface,
  PoolAggregate
} from '../types'
import { collectorHealth, noteError, reportHealth } from './health'
import { forceDumpNextTick, sampleModel } from './model'
import { publishOverview } from './overview'
import { isCurrent, type SweepRuntime } from './runtime'

/**
 * How often the model half still walks, on the ticks somebody is looking.
 *
 * Six seconds rather than every two, because what it is producing here is not
 * the dashboard - it is the lease and interface tables somebody pulls when
 * they open the Devices page, and a table that is at most six seconds old when
 * it is opened is the same table. The saving is real: a router with the module
 * open pays two paged ubus calls every third tick instead of every one.
 */
const MODEL_EVERY_MS = 6_000

/**
 * Whether this router describes its own dashboard.
 *
 * Asked of the agent's own published method list, not of a version number, and
 * that is not a stylistic choice - it is the only question that can be
 * answered. `dashboard` arrived at packages 2.6.0 WITHOUT moving `apiVersion`,
 * because the policy is that a new method bumps `contractRev` and leaves the
 * API version alone (`packages/contract/README.md`). So a 2.5.0 agent and a
 * 2.6.0 agent both report apiVersion 3, and only one of them has the verb. It
 * is the same gate T71 put on `readiness` for the same reason.
 */
export function usePollRoad(capability: AgentCapability | null): boolean {
  return !!capability && capability.usable && capability.methods.includes('dashboard')
}

function deps(runtime: SweepRuntime, capability: AgentCapability): AgentDeps {
  return { ctx: runtime.ctx, capability: () => capability }
}

/** A required nonnegative counter. */
function count(value: number | null | undefined): number {
  return typeof value === 'number' && value > 0 ? Math.trunc(value) : 0
}

/** Unknown measurements stay unknown on tiles and in the history. */
function measured(value: number | null | undefined): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

/**
 * The pool row, with the two aliases this module's own surfaces read.
 *
 * `rx`/`tx` and `rxRate`/`txRate` are the same bytes per second under two
 * names. The pair predates the router owning this payload and the tiles are
 * written against it, so the projection supplies both rather than the renderer
 * learning a second spelling.
 */
function poolAggregate(agg: AgentRecords.PoolAgg | undefined): PoolAggregate {
  const rx = count(agg?.rx)
  const tx = count(agg?.tx)
  return {
    total: count(agg?.total),
    up: count(agg?.up),
    dialing: count(agg?.dialing),
    error: count(agg?.error),
    stopped: count(agg?.stopped),
    rx,
    tx,
    rxRate: rx,
    txRate: tx
  }
}

function counts(said: AgentRecords.OverviewCounts | undefined): OpenWrtOverviewCounts {
  return {
    ifTotal: count(said?.ifTotal),
    ifOmitted: count(said?.ifOmitted),
    wanUp: count(said?.wanUp),
    wanErr: count(said?.wanErr),
    devices: measured(said?.devices),
    // Missing binder measurements are gaps, not zero clients.
    bound: measured(said?.bound),
    waiting: measured(said?.waiting),
    wanFree: measured(said?.wanFree),
    wanErrBound: measured(said?.wanErrBound),
    pppDial: count(said?.pppDial),
    directOk: measured(said?.directOk),
    directHeld: measured(said?.directHeld)
  }
}

/**
 * One interface row, with its start moved onto this clock.
 *
 * `upSince` arrives as the router's monotonic stamp, so the age is taken
 * against the sample it came with - `sampledAt - upSince` is exactly how long
 * that interface has been up, whatever either machine thinks the date is.
 */
function overviewIface(
  row: AgentRecords.OverviewIface,
  sampledAt: number,
  now: number
): OverviewIface {
  const status = row.status ?? 'stopped'
  const upSince = count(row.upSince)
  return {
    name: row.name ?? '',
    proto: row.proto ?? '',
    device: row.device ?? '',
    status,
    statusBadges: statusBadges(status),
    ipv4: row.ipv4 ?? '',
    upSince: upSince > 0 ? now - Math.max(0, sampledAt - upSince) : 0,
    uptimeLabel: row.uptimeLabel ?? '',
    rxRate: count(row.rxRate),
    txRate: count(row.txRate)
  }
}

/**
 * The router's overview, as this module's own payload.
 *
 * `slowAt` and `health` are not the router's to answer and are not asked for:
 * one is when THIS module last ran its slow probe, the other is whether this
 * module's own collector is working. A router cannot report that it has stopped
 * being reachable.
 */
export function projectOverview(
  runtime: SweepRuntime,
  said: AgentRecords.Overview,
  now: number
): OpenWrtOverview {
  const sys = said.sys
  const sampledAt = count(said.t)
  const uptimeSec = count(sys?.uptimeSec)
  return {
    t: now,
    slowAt: runtime.slowAt,
    sys: {
      uptimeSec,
      load1: measured(sys?.load1),
      memTotal: count(sys?.memTotal),
      memFree: count(sys?.memFree),
      uptimeLabel: sys?.uptimeLabel ?? '',
      // Re-derived here rather than taken from `sys.bootAt`, which is the same
      // subtraction done against the router's monotonic sample time.
      bootAt: uptimeSec > 0 ? now - uptimeSec * 1_000 : 0,
      memUsed: count(sys?.memUsed),
      memPct: count(sys?.memPct)
    },
    counts: counts(said.counts),
    ifaces: (said.ifaces ?? []).map((row) => overviewIface(row, sampledAt, now)),
    poolAgg: poolAggregate(said.poolAgg),
    health: collectorHealth(runtime)
  }
}

/**
 * The model half, on the ticks that want it.
 *
 * Nobody looking means nobody is about to open the Devices page, and the
 * binding and pool domains fetch their own rows off their own daemons - so
 * there is nothing on an idle router that this walk would answer and nothing
 * would read. A mutation still forces one through `forceDumpNextTick`, which is
 * what makes the table fresh the moment after somebody changes something.
 */
async function modelHalf(
  runtime: SweepRuntime,
  generation: number,
  capability: AgentCapability,
  at: number
): Promise<void> {
  // Nobody looking, nothing to produce - whatever is pending. `dumpNextTick`
  // bypasses the PACING below, not this: it is set by a mutation and by the
  // runtime's own first tick, and neither is a reason to walk two paged lists
  // against a router whose module tab is closed. It stays set until a walk
  // clears it, so the first tick after somebody opens the page is the one
  // that pays for it.
  if (!runtime.ctx.tabActive) return
  if (!runtime.dumpNextTick && at - runtime.modelAt < MODEL_EVERY_MS) return
  runtime.modelAt = at
  await sampleModel(runtime, generation, capability, at)
}

/**
 * One tick on the ubus road.
 *
 * `watch: true` is what keeps the router's own five-second sampler alive, and
 * the reply is the ring it has been filling - so a tick that arrives between
 * two samples is answered out of memory rather than costing a second reading of
 * `/proc/net/dev` on a five-thousand-session router.
 */
export async function samplePoll(
  runtime: SweepRuntime,
  generation: number,
  capability: AgentCapability
): Promise<void> {
  if (!isCurrent(runtime, generation)) return

  const reply = await objectCall<AgentReplies.DashboardReply>(
    deps(runtime, capability),
    AGENT_OBJECT,
    'dashboard',
    { watch: true }
  )
  if (!isCurrent(runtime, generation)) return

  if (!reply.ok || !reply.data) {
    if (!runtime.fastFailed) {
      runtime.fastFailed = true
      const message = `dashboard read failed (${reply.error ?? 'the agent did not answer'})`
      runtime.ctx.log(`openwrt: ${message}`)
      noteError(runtime, message)
      reportHealth(runtime)
    }
    return
  }

  const said = reply.data.overview
  if (!said || reply.data.read === false) {
    // The agent is answering and has nothing yet, or its interface store is
    // still being audited. Not a failure - it is the first few seconds of a
    // router with five thousand interfaces on it - so the last overview stays
    // on screen and the health record keeps saying the collector is working.
    return
  }

  runtime.fastFailed = false
  const at = Date.now()
  // A watch can return the previous idle ring before its next sample.
  // Both router stamps use monotonic milliseconds, so their difference is
  // meaningful even when this machine and the router disagree on the date.
  const observedAt = measured(reply.data.observedAt)
  const sampledAt = measured(said.t)
  const age = observedAt !== null && sampledAt !== null ? Math.max(0, observedAt - sampledAt) : 0
  const sampleAt = at - age

  // The router came back up while nobody was looking. Read off the same uptime
  // the tiles show, which is the only reading either road has: a router whose
  // uptime went backwards by more than the jitter between two samples has
  // restarted, and the binding rules it is carrying are the ones its daemon
  // wrote afterwards rather than the ones this module last saw.
  const uptimeSec = count(said.sys?.uptimeSec)
  const rebooted =
    runtime.previousUptime > 0 && uptimeSec > 0 && uptimeSec + 5 < runtime.previousUptime
  runtime.previousUptime = uptimeSec

  // Stamped before the projection: the health record travels inside the
  // payload `publishOverview` builds, so it has to already be current.
  runtime.lastFastT = sampleAt
  publishOverview(runtime, projectOverview(runtime, said, sampleAt))

  if (rebooted) {
    forceDumpNextTick(runtime)
    await runtime.hooks.onRouterReboot?.(runtime.latest)
  }

  // The tick's heartbeat, on every tick and not only on the ones that also walk
  // the model half: the pool and the binding domains re-read their own daemons
  // here, and they are what the Connection page is built from. Before this
  // called them, a router new enough to describe its own dashboard had a
  // dashboard that moved every two seconds over tables that never changed.
  await runtime.hooks.onSample?.(runtime.latest)
  await modelHalf(runtime, generation, capability, at)
}
