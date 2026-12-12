/**
 * The slow tick: the scale limits and the router's own clock, off `bm.agent
 * tune_get` and `bm.agent info` instead of the shell probe `slow.ts` used to
 * run.
 *
 * `logread`, `uci show network` and `uci show firewall` went with it. The
 * PPPoE log enrichment they fed is the router's own now - `ctl/metrics.uc
 * interfaces()` folds the same log lines into `errorCode` before this module
 * ever asks - and the WAN-table map and the LAN firewall zone they read for
 * the routing-table audit and for pool forwarding went with `queries.ts`'s
 * table window and `service/slow.ts` `lanZone` (grep this module for either
 * name before assuming one is still read from here).
 */
import { agentCall, tuneGet, type AgentDeps, type TuneValues } from '../agent'
import type { AgentReplies } from '../agent/contract'
import type { AgentCapability } from '../probe'
import { noteError, reportHealth } from './health'
import { sampleHistory } from './history'
import { isCurrent, type SweepRuntime } from './runtime'

function deps(runtime: SweepRuntime, capability: AgentCapability): AgentDeps {
  return { ctx: runtime.ctx, capability: () => capability }
}

/**
 * `runtime.sysctl`'s keys, read off `tune_get`'s `values` exactly as
 * `limits.ts` `KEYS[].sysctl`/`COUNT_KEY` name them - the two are not the same
 * import (`limits.ts` does not export its table) so this list has to be kept
 * in step with it by hand; `openwrt-limits.test.ts` reads the router-facing
 * side of the same names.
 */
const SYSCTL_KEYS: ReadonlyArray<readonly [keyof TuneValues, string]> = [
  ['conntrack_max', 'net.netfilter.nf_conntrack_max'],
  ['gc_thresh1', 'net.ipv4.neigh.default.gc_thresh1'],
  ['gc_thresh2', 'net.ipv4.neigh.default.gc_thresh2'],
  ['gc_thresh3', 'net.ipv4.neigh.default.gc_thresh3'],
  ['conntrack_count', 'net.netfilter.nf_conntrack_count']
]

/** A null value - "the question could not be asked" (`tune.uc current()`) - is left out rather than written as zero. */
function sysctlFrom(values: TuneValues): Record<string, number> {
  const out: Record<string, number> = {}
  for (const [field, key] of SYSCTL_KEYS) {
    const value = values[field]
    if (typeof value === 'number') out[key] = value
  }
  return out
}

export async function sampleSlow(runtime: SweepRuntime, generation: number): Promise<void> {
  if (!isCurrent(runtime, generation)) return
  const capability = runtime.hooks.agent?.() ?? null
  // No agent, nothing to ask - quietly, because a router without one already
  // has a readiness row saying so, and this is not a second place to repeat
  // it every thirty seconds in the log.
  if (!capability || !capability.usable) return
  const callDeps = deps(runtime, capability)

  const [tune, info] = await Promise.all([
    tuneGet(callDeps),
    agentCall<AgentReplies.InfoReply>(callDeps, 'info')
  ])
  if (!isCurrent(runtime, generation)) return

  if (!tune.ok && !info.ok) {
    if (!runtime.slowFailed) {
      runtime.slowFailed = true
      const message = `slow tick failed (${tune.error ?? info.error ?? 'the agent did not answer'})`
      runtime.ctx.log(`openwrt: ${message}`)
      noteError(runtime, message)
      reportHealth(runtime)
    }
    return
  }
  runtime.slowFailed = false

  if (tune.ok && tune.data && tune.data.ok !== false && tune.data.values) {
    runtime.sysctl = sysctlFrom(tune.data.values)
    runtime.flowOffload = tune.data.values.flow_offload
  }
  // Otherwise the last good reading stands - the same keep-the-last-answer
  // rule the UCI table and the firewall zones used to follow: one tick that
  // did not answer is a hiccup in the pipe, not a router that lost its scale
  // limits.

  if (info.ok && info.data && typeof info.data.started === 'number' && typeof info.data.uptime === 'number') {
    // The router's own clock, refreshed: `time()` at this call is `started +
    // uptime` (`agent/ctl/info.uc:522-523`), the same reading the bootstrap
    // seeds `AgentFacts.clock` from. `service/model.ts` puts a lease's expiry
    // on it.
    runtime.routerClock = { routerSec: info.data.started + info.data.uptime, at: Date.now() }
  }

  runtime.slowAt = Date.now()
  // The floor under the fast tick's own sampling: a router whose fast sweep
  // has stalled still lands on the chart at the slow cadence.
  sampleHistory(runtime, runtime.slowAt)
}
