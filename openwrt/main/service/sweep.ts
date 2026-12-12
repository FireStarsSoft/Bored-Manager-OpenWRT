import type { ModuleContext, ModulePoller } from '@shared/modules'
import type { ConfigStore } from '../config'
import type { HostStore } from '../store'
import type { OpenWrtOverview, OpenWrtSeriesPoint, RouterModel } from '../types'
import { noteError, reportHealth } from './health'
import { forceDumpNextTick } from './model'
import { samplePoll, usePollRoad } from './poll'
import { sampleSlow } from './reading'
import {
  createSweepRuntime,
  isCurrent,
  resetRuntime,
  type FastSweepHooks,
  type SweepRuntime
} from './runtime'

/**
 * The tick when this router has no road to take at all: no usable agent, or
 * one too old to describe its own dashboard (`usePollRoad`). There is no
 * second transport to fall back to any more - T83 removed the shell sweep -
 * so nothing is sent, and the only thing this does is say so once per failure
 * streak, the same rule `fastFailed` follows on the road that does answer.
 */
async function noRoad(runtime: SweepRuntime, generation: number): Promise<void> {
  if (!isCurrent(runtime, generation)) return
  if (!runtime.fastFailed) {
    runtime.fastFailed = true
    const message =
      'dashboard readings are unavailable; reinstall or update the router packages in Module settings, then refresh readiness'
    runtime.ctx.log(`openwrt: ${message}`)
    noteError(runtime, message)
    reportHealth(runtime)
  }
}

/**
 * The router's own sample plus the scale limits, over ubus. Every collector
 * tick is one or two bounded ubus calls; large tables remain in `latest` and
 * are never streamed.
 *
 * The object is a facade over one `SweepRuntime`: it owns the two pollers, it
 * refuses to start a tick while the previous one is still in flight, and it
 * hands everything else to the free functions in this folder.
 */
export class FastSweep {
  readonly fastPoller: ModulePoller
  readonly slowPoller: ModulePoller

  private runtime: SweepRuntime

  constructor(
    ctx: ModuleContext,
    config: ConfigStore,
    store: HostStore,
    hooks: FastSweepHooks = {}
  ) {
    this.runtime = createSweepRuntime(ctx, config, store, hooks)
    this.fastPoller = ctx.createPoller('openwrt:fast', () => this.run())
    this.slowPoller = ctx.createPoller('openwrt:slow', () => this.runSlow())
  }

  get latest(): RouterModel | null {
    return this.runtime.latest
  }

  get overview(): OpenWrtOverview | null {
    return this.runtime.overview
  }

  get slowAt(): number {
    return this.runtime.slowAt
  }

  get series(): OpenWrtSeriesPoint[] {
    return this.runtime.series
  }

  /** The scale limits as the last slow tick read them off `tune_get`. */
  get sysctl(): Readonly<Record<string, number>> {
    return this.runtime.sysctl
  }

  /** fw4's flow_offloading flag; null until a slow tick has answered. */
  get flowOffload(): boolean | null {
    return this.runtime.flowOffload
  }

  forceDumpNextTick(): void {
    forceDumpNextTick(this.runtime)
  }

  /**
   * One fast tick, on whichever road this router can take.
   *
   * The verdict is read here rather than latched at construction: the agent
   * arrives, is updated or is removed between two readiness cycles, and the
   * collector changing road on the next tick is the behaviour the rest of this
   * module already has.
   */
  run(): Promise<void> {
    if (this.runtime.fastFlight) return this.runtime.fastFlight
    const generation = this.runtime.generation
    const capability = this.runtime.hooks.agent?.() ?? null
    const tick = usePollRoad(capability)
      ? samplePoll(this.runtime, generation, capability as NonNullable<typeof capability>)
      : noRoad(this.runtime, generation)
    const pending = tick.finally(() => {
      if (this.runtime.fastFlight === pending) this.runtime.fastFlight = null
    })
    this.runtime.fastFlight = pending
    return pending
  }

  runSlow(): Promise<void> {
    if (this.runtime.slowFlight) return this.runtime.slowFlight
    const generation = this.runtime.generation
    const pending = sampleSlow(this.runtime, generation).finally(() => {
      if (this.runtime.slowFlight === pending) this.runtime.slowFlight = null
    })
    this.runtime.slowFlight = pending
    return pending
  }

  reset(): void {
    resetRuntime(this.runtime)
    this.fastPoller.stop()
    this.slowPoller.stop()
  }

  dispose(): void {
    this.runtime.stopped = true
    this.runtime.generation += 1
    this.fastPoller.stop()
    this.slowPoller.stop()
  }
}
