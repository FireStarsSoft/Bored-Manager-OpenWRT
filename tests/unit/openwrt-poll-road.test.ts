import { describe, expect, it, vi } from 'vitest'
import type { ModuleExecResult } from '@shared/modules'
import activate from '../../openwrt/main/index'
import { ConfigStore } from '../../openwrt/main/config'
import { FastSweep } from '../../openwrt/main/service'
import { HostStore } from '../../openwrt/main/store'
import type { OpenWrtOverview } from '../../openwrt/main/types'
import { carrierMatches } from '../../openwrt/main/wanbind/pool'
import { agentOverview, fakeAgent, type AgentDaemon } from '../helpers/agent'
import { moduleHarness, sharedModuleConfig } from '../helpers/module-harness'
import { DASHBOARD_AGENT_INFO, isBootstrapCommand, routerBootstrapOutput } from '../helpers/router'
import { bindingCapability } from '../helpers/wanbind'

/**
 * The collector on a router that describes its own dashboard.
 *
 * Everything here is about what the fast tick COSTS and what it says. The
 * router has taken the sample already - it folds its interfaces, its pool and
 * its binder into the overview every five seconds while somebody is watching -
 * so the module's tick is one ubus call that reads the ring, and the payload it
 * pushes has to be the same shape as the one the shell sweep built, with every
 * timestamp moved onto this machine's clock.
 */

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

const settle = async (rounds = 10): Promise<void> => {
  for (let index = 0; index < rounds; index++) {
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

/**
 * A router with a 2.6.0 agent, its dashboard, and nothing else at all.
 *
 * `tabActive` is false by default, which is the case the counting below is
 * about: nobody has the module open, so the only thing the collector should do
 * is read the router's own sample.
 */
function pollRouter(options: { tabActive?: boolean; agent?: AgentDaemon } = {}): {
  harness: ReturnType<typeof moduleHarness>
  agent: AgentDaemon
  /** Shell commands that are neither the probe nor a ubus call. */
  shell: () => string[]
} {
  const agent = options.agent ?? fakeAgent({ release: '2.6.0' })
  const shell: string[] = []
  const harness = moduleHarness(
    'openwrt',
    (command) => {
      if (isBootstrapCommand(command)) return ok(routerBootstrapOutput({ agent: DASHBOARD_AGENT_INFO }))
      const answered = agent.answer(command)
      if (answered) return answered
      // Anything that is not a ubus call to one of the three objects: the
      // opening round trip, or a command this module has no shell road left
      // to send at all since T83.
      if (!command.startsWith('ubus -S call')) shell.push(command)
      return ok('')
    },
    { config: sharedModuleConfig(null), tabActive: options.tabActive ?? false }
  )
  return { harness, agent, shell: () => shell }
}

function overviews(harness: ReturnType<typeof moduleHarness>): OpenWrtOverview[] {
  return harness.emit.mock.calls
    .filter((call) => call[0] === 'overview')
    .map((call) => call[1] as OpenWrtOverview)
}

describe('the fast tick on a router that has already sampled itself', () => {
  it('is one call, and it asks the router to keep sampling', async () => {
    // The promise of 2.6.0, as a count. The shell sweep it replaces was one
    // command with seven sections in it, run thirty times a minute against a
    // router nobody was looking at; this is one ubus call that reads a ring the
    // router filled on its own timer.
    const { harness, agent, shell } = pollRouter()
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()

    // Counted across the tick itself, because the readiness cycle is its own
    // poller and its own question about this router - what is being counted
    // here is what ONE COLLECTOR TICK costs.
    const before = agent.calls.length
    const shellBefore = shell().length
    await harness.ticks[0]?.()
    await settle()

    expect(agent.calls.slice(before).map((call) => call.verb)).toEqual(['dashboard'])
    // `watch: true` is what keeps the router's own five-second sampler alive.
    // Without it every read answers out of a ring nothing is filling.
    expect(agent.payloads('dashboard').at(-1)).toEqual({ watch: true })
    // And no shell command at all: no sweep, no slow probe, nothing.
    expect(shell().slice(shellBefore)).toEqual([])
    runtime.dispose?.()
  })

  it('still walks bm.agent interfaces and devices, paced, once somebody is looking', async () => {
    // The model half. `bm.agent dashboard` does not answer the lease table or
    // the full interface list, and the Devices page is built from both - so
    // `service/model.ts` walks `interfaces`/`devices` for it, paced so it
    // runs on one tick in three and only while the module is open.
    const { harness, agent } = pollRouter({ tabActive: true })
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()

    await harness.ticks[0]?.()
    await settle()
    expect(agent.count('interfaces')).toBe(1)
    expect(agent.count('devices')).toBe(1)

    // A second tick moments later asks the router for the dashboard again and
    // does not repeat the walk.
    await harness.ticks[0]?.()
    await settle()
    expect(agent.count('interfaces')).toBe(1)
    expect(agent.count('devices')).toBe(1)
    runtime.dispose?.()
  })
})

describe('the overview the router hands over', () => {
  it('preserves cached sample age across overview, history and interface clocks', async () => {
    const now = Date.UTC(2026, 8, 21, 12)
    vi.useFakeTimers()
    vi.setSystemTime(now)
    let runtime: ReturnType<typeof activate> | undefined
    try {
      const agent = fakeAgent({ release: '3.0.0' })
      agent.on('dashboard', () => ({
        overview: agentOverview({ t: 3_600_000 }), read: true,
        sampledAt: 3_600_000, observedAt: 3_660_000, sampling: true, series: []
      }))
      const { harness } = pollRouter({ agent })
      const history = vi.spyOn(harness.ctx, 'addHistory')
      runtime = activate(harness.ctx)
      runtime.applyPollers?.()
      await vi.advanceTimersByTimeAsync(1)
      await harness.ticks[0]?.()
      await vi.advanceTimersByTimeAsync(1)
      const overview = overviews(harness).at(-1)!
      expect(overview.t).toBeGreaterThanOrEqual(now - 60_000)
      expect(overview.t).toBeLessThan(now - 59_990)
      expect(overview.health.lastFastT).toBe(overview.t)
      expect(overview.sys.bootAt).toBe(overview.t - 3_600_000)
      expect(overview.ifaces[0].upSince).toBe(overview.t - 600_000)
      expect(history.mock.calls.at(-1)?.[0].t).toBe(overview.t)
    } finally {
      runtime?.dispose?.()
      vi.useRealTimers()
    }
  })

  it('preserves missing binder measurements and load as unknown, including history gaps', async () => {
    const data = agentOverview()
    data.counts = { ...data.counts!, devices: null, bound: null, waiting: null, wanFree: null, wanErrBound: null, directOk: null, directHeld: null }
    data.sys = { ...data.sys!, load1: null }
    const { harness } = pollRouter({ agent: fakeAgent({ release: '3.0.0', overview: data }) })
    const history = vi.spyOn(harness.ctx, 'addHistory')
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()
    await harness.ticks[0]?.()
    await settle()
    expect(overviews(harness).at(-1)).toMatchObject({ counts: { devices: null, bound: null, waiting: null, directOk: null }, sys: { load1: null } })
    const point = history.mock.calls.at(-1)?.[0]
    expect(point).toBeDefined()
    expect(point).not.toHaveProperty('bound')
    expect(point).not.toHaveProperty('devices')
    expect(point).not.toHaveProperty('load1')
    runtime.dispose?.()
  })
  it('re-stamps every one of the router\'s clocks onto this one', async () => {
    // The defect this exists to catch is silent and total: `millis()` on the
    // router is the MONOTONIC clock, so its sample time is "milliseconds since
    // this router booted". Passed through, every point on the History rail and
    // every interface start would sit in January 1970, and the charts would
    // look exactly as empty as a router that had stopped answering.
    const now = Date.UTC(2026, 8, 16, 12, 0, 0)
    vi.useFakeTimers()
    vi.setSystemTime(now)
    try {
      const agent = fakeAgent({
        release: '2.6.0',
        // Up for an hour, with an interface that came up ten minutes ago.
        overview: agentOverview({ t: 3_600_000 })
      })
      const { harness } = pollRouter({ agent })
      const runtime = activate(harness.ctx)
      runtime.applyPollers?.()
      await vi.advanceTimersByTimeAsync(1)
      await harness.ticks[0]?.()
      await vi.advanceTimersByTimeAsync(1)

      const overview = overviews(harness).at(-1)
      expect(overview).toBeDefined()
      // The sample is now, not three hours after some other machine booted.
      // Asserted as a date rather than as an exact millisecond: the point is
      // which epoch it is in, and the router's own stamp would land in 1970.
      expect(overview?.t).toBeGreaterThanOrEqual(now)
      expect(overview?.t).toBeLessThan(now + 10_000)
      // The router has been up an hour, so it booted an hour before the sample.
      expect(overview?.sys.bootAt).toBe((overview?.t ?? 0) - 3_600_000)
      // And the interface came up ten minutes ago, which is `sampledAt -
      // upSince` on the router's clock laid back on this one.
      expect(overview?.ifaces[0]?.upSince).toBe((overview?.t ?? 0) - 600_000)
      runtime.dispose?.()
    } finally {
      vi.useRealTimers()
    }
  })

  it('carries the numbers the router folded, and the badges this side draws', async () => {
    const { harness } = pollRouter()
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()
    await harness.ticks[0]?.()
    await settle()

    const overview = overviews(harness).at(-1)
    expect(overview?.counts).toMatchObject({ devices: 4, bound: 2, waiting: 1, wanUp: 1 })
    // `rx`/`tx` and `rxRate`/`txRate` are the same bytes per second under two
    // names, and the tiles are written against the second pair - which the
    // router does not answer with.
    expect(overview?.poolAgg).toMatchObject({ rx: 3_000, tx: 4_000, rxRate: 3_000, txRate: 4_000 })
    // A badge is a rendering decision and stays on this side.
    expect(overview?.ifaces[0]?.statusBadges.length).toBeGreaterThan(0)
    // And the health record is this module's own: a router cannot report that
    // it has stopped being reachable.
    expect(overview?.health).toMatchObject({ fastOk: true })
    expect(overview?.health.lastFastT).toBeGreaterThan(0)
    runtime.dispose?.()
  })

  it('keeps the last numbers and says so when the router stops answering', async () => {
    const agent = fakeAgent({ release: '2.6.0' })
    const { harness } = pollRouter({ agent })
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()
    await harness.ticks[0]?.()
    await settle()
    expect(overviews(harness).at(-1)?.health.fastOk).toBe(true)

    agent.on('dashboard', () => ({ code: 1, stdout: '', stderr: 'Command failed: Not found' }))
    await harness.ticks[0]?.()
    await settle()

    const last = overviews(harness).at(-1)
    // Re-pushed rather than dropped: the numbers on the page are the last ones
    // that were true, and the banner beside them says they have stopped moving.
    expect(last?.counts.devices).toBe(4)
    expect(last?.health.fastOk).toBe(false)
    expect(last?.health.lastError).toContain('dashboard read failed')
    runtime.dispose?.()
  })

  it('publishes nothing at all while the router is still auditing itself', async () => {
    // `read: false` is the agent saying its interface store is incomplete - the
    // first few seconds on a router with five thousand interfaces. Not a
    // failure, so the health record must not say one; not an answer either, so
    // nothing is published over the numbers already on screen.
    const agent = fakeAgent({
      release: '2.6.0',
      overview: agentOverview({ read: false, auditing: { done: 350, total: 5_000 } })
    })
    const { harness } = pollRouter({ agent })
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()
    await harness.ticks[0]?.()
    await settle()

    expect(overviews(harness)).toEqual([])
    runtime.dispose?.()
  })
})

describe('which road the collector takes', () => {
  it('is decided by the method list, not by the version number', async () => {
    // `dashboard` arrived at packages 2.6.0 without moving `apiVersion` - the
    // policy is that a new method bumps `contractRev` and leaves the API
    // version alone - so an agent that answers the same `apiVersion` as one
    // with the verb, but without it in its own published list, is the case a
    // gate on the number could not tell from a router that has it.
    const agent = fakeAgent({ release: '2.6.0', methods: [] })
    const ran: string[] = []
    const harness = moduleHarness(
      'openwrt',
      (command) => {
        if (isBootstrapCommand(command)) {
          return ok(routerBootstrapOutput({ agent: { ...DASHBOARD_AGENT_INFO, methods: [] } }))
        }
        const answered = agent.answer(command)
        if (answered) return answered
        if (!command.startsWith('ubus -S call')) ran.push(command)
        return ok('')
      },
      { config: sharedModuleConfig(null), tabActive: false }
    )
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()
    await harness.ticks[0]?.()
    await settle()

    expect(agent.count('dashboard')).toBe(0)
    // No road at all when the agent cannot describe its own dashboard: T83
    // removed the shell fall back, so the tick notes it once and sends
    // nothing rather than falling back to a shell sweep.
    expect(ran).toEqual([])
    runtime.dispose?.()
  })
})

describe('the collector never leaves ubus', () => {
  it('the collector sends no shell command', async () => {
    // A runtime ticked fast and slow on a ready router: every `ctx.exec` is
    // the bootstrap or a `ubus -S call`, whichever tick it came from.
    const { harness } = pollRouter({ tabActive: true })
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()

    await harness.ticks[0]?.()
    await harness.ticks[1]?.()
    await settle()

    const commands = harness.exec.mock.calls.map(([command]) => command as string)
    expect(commands.length).toBeGreaterThan(0)
    expect(
      commands.every((command) => isBootstrapCommand(command) || command.startsWith('ubus -S call'))
    ).toBe(true)
    runtime.dispose?.()
  })
})

describe('the model half builds the device table', () => {
  it('the device table is built from bm.agent devices and interfaces', async () => {
    const agent = fakeAgent({
      release: '2.6.0',
      interfaces: [
        {
          name: 'lan',
          proto: 'static',
          device: 'br-lan',
          mainDevice: 'br-lan',
          up: true,
          pending: false,
          errorCode: '',
          table: 0,
          l3Device: 'br-lan',
          ipv4: '10.0.0.1/24',
          uptimeSec: 3_600,
          rxRate: 0,
          txRate: 0
        }
      ],
      devices: [
        {
          host: 'desk',
          mac: 'aa:bb:cc:dd:ee:01',
          ip: '10.0.0.11',
          lan: 'lan',
          wan: 'wan1',
          state: 'bound',
          expires: 0
        }
      ]
    })
    const { harness } = pollRouter({ agent, tabActive: true })
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()

    await harness.ticks[0]?.()
    await settle()

    const rows = harness.handlers.get('deviceRows')?.() as Array<Record<string, unknown>>
    const row = rows.find((one) => one.ip === '10.0.0.11')
    // No `bm.wanbind` daemon is faked here, so this is the fallback path:
    // the router's own join on the lease (`bm.agent devices` `wan`) is what
    // names it.
    expect(row).toMatchObject({ host: 'desk', mac: 'aa:bb:cc:dd:ee:01', wan: 'wan1' })
    runtime.dispose?.()
  })

  it('a PPPoE WAN stays in its carrier pool while it is up', async () => {
    const agent = fakeAgent({
      release: '2.6.0',
      interfaces: [
        {
          name: 'wan5',
          proto: 'pppoe',
          device: 'pppoe-wan5',
          mainDevice: 'eth4.105',
          up: true,
          pending: false,
          errorCode: '',
          table: 0,
          l3Device: 'pppoe-wan5',
          ipv4: '198.51.100.9/32',
          uptimeSec: 600,
          rxRate: 0,
          txRate: 0
        }
      ]
    })
    const capability = bindingCapability({ methods: ['dashboard'] })
    const harness = moduleHarness('openwrt', (command) => agent.answer(command) ?? ok(''), {
      config: sharedModuleConfig(null)
    })
    const config = new ConfigStore(harness.ctx)
    const store = new HostStore(harness.ctx, () => config.effectiveRules())
    const sweep = new FastSweep(harness.ctx, config, store, { agent: () => capability })

    await sweep.run()

    // `mainDevice` is netifd's own device, uncollapsed - the carrier this
    // session dials on - and it is what the model counts the pool by; the
    // `pppoe-` device the interfaces table shows once the session is up
    // would have dropped this WAN out of `eth4`'s pool for as long as it
    // stayed up.
    const iface = sweep.latest?.ifaces.find((one) => one.name === 'wan5')
    expect(iface?.device).toBe('eth4.105')
    expect(carrierMatches(iface?.device ?? '', 'eth4')).toBe(true)
    sweep.dispose()
  })
})

describe('the slow tick', () => {
  it('the slow tick reads tune_get into the limits and keeps the last answer on failure', async () => {
    const agent = fakeAgent({
      tune: {
        conntrack_max: 131_072,
        gc_thresh1: 8_192,
        gc_thresh2: 16_384,
        gc_thresh3: 16_384,
        conntrack_count: 5_000,
        flow_offload: true
      }
    })
    const capability = bindingCapability({ methods: ['dashboard'] })
    const harness = moduleHarness('openwrt', (command) => agent.answer(command) ?? ok(''), {
      config: sharedModuleConfig(null)
    })
    const config = new ConfigStore(harness.ctx)
    const store = new HostStore(harness.ctx, () => config.effectiveRules())
    const sweep = new FastSweep(harness.ctx, config, store, { agent: () => capability })

    await sweep.runSlow()

    expect(sweep.sysctl['net.netfilter.nf_conntrack_max']).toBe(131_072)
    expect(sweep.sysctl['net.ipv4.neigh.default.gc_thresh3']).toBe(16_384)
    expect(sweep.flowOffload).toBe(true)

    // The router stops answering `tune_get`; the last good reading stands
    // rather than being cleared, the same rule the UCI table and the
    // firewall zones used to follow on the shell road.
    agent.on('tune_get', () => ({ code: 1, stdout: '', stderr: 'Command failed: Not found' }))
    await sweep.runSlow()

    expect(sweep.sysctl['net.netfilter.nf_conntrack_max']).toBe(131_072)
    expect(sweep.flowOffload).toBe(true)
    sweep.dispose()
  })
})
