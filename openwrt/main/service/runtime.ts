/**
 * The mutable state every free function in this folder takes as its first
 * argument, plus the guard each of them opens with.
 *
 * `generation` is what makes a host change abandon a tick already in flight. A
 * tick can await a ubus call that easily outlives the machine it was started
 * against; publishing its answer afterwards would put one router's numbers on
 * another router's dashboard. `FastSweep` owns exactly one runtime and decides
 * nothing itself.
 */
import type { ModuleContext } from '@shared/modules'
import type { ConfigStore } from '../config'
import type { AgentCapability } from '../probe'
import type { HostStore } from '../store'
import type {
  OpenWrtOverview,
  OpenWrtSeriesPoint,
  RouterModel
} from '../types'

export interface FastSweepHooks {
  /**
   * The router-side capability verdict, read per tick and never captured.
   *
   * What decides which road the collector takes: an agent new enough to
   * describe its own dashboard, or no road at all. Read per tick for the
   * reason every other capability read in this module is - an `apk add`
   * lands between two readiness cycles, and the changeover is meant to be a
   * tick rather than a reconnect.
   */
  agent?(): AgentCapability
  /**
   * The tick's heartbeat: every domain re-reads its own daemon here.
   *
   * `model` is null on a router this collector cannot yet read a model off -
   * before the first model walk has landed, or on a tick where nothing asked
   * for one. Neither domain reads it: the instances live on the router and
   * the pool lives on the router, so what this hook means now is "ask them
   * again", and the argument is what is left of the arrangement where this
   * module read the router itself.
   */
  onSample?(model: RouterModel | null): void | Promise<void>
  /** Null when there is no model yet to have noticed the reboot in. */
  onRouterReboot?(model: RouterModel | null): void | Promise<void>
}

export interface SweepRuntime {
  ctx: ModuleContext
  config: ConfigStore
  store: HostStore
  hooks: FastSweepHooks

  latest: RouterModel | null
  overview: OpenWrtOverview | null
  slowAt: number
  series: OpenWrtSeriesPoint[]
  /** The scale limits as the last slow tick read them off `tune_get`. */
  sysctl: Record<string, number>
  /** fw4's flow_offloading flag; null until a slow tick has answered. */
  flowOffload: boolean | null
  /**
   * This router's own clock - `routerSec` seconds since its epoch at app-clock
   * time `at` - seeded from the bootstrap's `AgentFacts.clock` by the model
   * half's first read and kept fresh by the slow tick's own `bm.agent info`
   * call. Null until either has answered, which is what leaves a lease's
   * expiry `expiresUnknown` rather than compared against nothing.
   */
  routerClock: { routerSec: number; at: number } | null

  previousUptime: number
  historyModelAt: number
  /** When the last history point was written, so the sample interval can be paced. */
  historyAt: number
  /**
   * When the model half last walked `bm.agent interfaces`/`devices`; 0 before
   * the first. Paced rather than run every tick - see `MODEL_EVERY_MS` in
   * `poll.ts`.
   */
  modelAt: number
  /** Forces the model half to walk on its next chance; see `forceDumpNextTick` in `model.ts`. */
  dumpNextTick: boolean
  /** False while the last `interfaces`/`devices` walk keeps failing. */
  dumpFailed: boolean
  generation: number
  stopped: boolean
  fastFlight: Promise<void> | null
  slowFlight: Promise<void> | null
  fastFailed: boolean
  slowFailed: boolean
  hookFailed: boolean
  lastFastT: number
  lastError: string
}

export function createSweepRuntime(
  ctx: ModuleContext,
  config: ConfigStore,
  store: HostStore,
  hooks: FastSweepHooks
): SweepRuntime {
  return {
    ctx,
    config,
    store,
    hooks,
    latest: null,
    overview: null,
    slowAt: 0,
    series: [],
    sysctl: {},
    flowOffload: null,
    routerClock: null,
    previousUptime: 0,
    historyModelAt: 0,
    historyAt: 0,
    modelAt: 0,
    dumpNextTick: true,
    dumpFailed: false,
    generation: 0,
    stopped: false,
    fastFlight: null,
    slowFlight: null,
    fastFailed: false,
    slowFailed: false,
    hookFailed: false,
    lastFastT: 0,
    lastError: ''
  }
}

export function resetRuntime(runtime: SweepRuntime): void {
  runtime.generation += 1
  runtime.latest = null
  runtime.overview = null
  runtime.slowAt = 0
  runtime.series = []
  runtime.sysctl = {}
  runtime.flowOffload = null
  runtime.routerClock = null
  runtime.previousUptime = 0
  runtime.historyModelAt = 0
  runtime.historyAt = 0
  runtime.modelAt = 0
  runtime.dumpNextTick = true
  runtime.dumpFailed = false
  runtime.fastFailed = false
  runtime.slowFailed = false
  runtime.hookFailed = false
  runtime.lastFastT = 0
  runtime.lastError = ''
}

/**
 * Whether the tick that started at `generation` may still touch anything. It is
 * re-asked after every await, not just at the top: disposal and a host change
 * both land while a command is in flight.
 */
export function isCurrent(runtime: SweepRuntime, generation: number): boolean {
  return !runtime.stopped && generation === runtime.generation && runtime.ctx.connected
}
