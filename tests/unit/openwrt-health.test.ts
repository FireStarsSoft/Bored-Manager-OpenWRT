import { describe, expect, it, vi } from 'vitest'
import type { ModuleExecResult } from '@shared/modules'
import activate from '../../openwrt/main/index'
import { ConfigStore, DEFAULT_RULES } from '../../openwrt/main/config'
import { Jobs, trimFinishedJob, type FinishedJob, type JobHistoryData, type JobStore } from '../../openwrt/main/jobs'
import { FastSweep } from '../../openwrt/main/service'
import { HostStore } from '../../openwrt/main/store'
import type { OpenWrtOverview } from '../../openwrt/main/types'
import { agentOverview, fakeAgent, healthyReadiness } from '../helpers/agent'
import { moduleHarness, sharedModuleConfig } from '../helpers/module-harness'
import { DASHBOARD_AGENT_INFO, isBootstrapCommand, routerBootstrapOutput } from '../helpers/router'
import { bindingCapability } from '../helpers/wanbind'

/**
 * Three ways this module used to say nothing when something was wrong: a
 * collector that stopped answering left the dashboard showing its last good
 * numbers, a firewall step that reloaded into no nft rule reported itself as a
 * clean green step, and a connection the router had no interface for looked
 * exactly like one somebody had stopped on purpose.
 */

const ok = (stdout: string, stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

const settle = async (rounds = 20): Promise<void> => {
  for (let index = 0; index < rounds; index++) {
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

/**
 * A `FastSweep` on the ubus road, over `answer` - a fake agent's own
 * `.answer`, or a hand-written responder that throws to stand in for a router
 * that has stopped answering at all.
 */
function newSweep(answer: (command: string) => ModuleExecResult): {
  sweep: FastSweep
  harness: ReturnType<typeof moduleHarness>
} {
  const harness = moduleHarness('openwrt', answer, { config: sharedModuleConfig(null) })
  const config = new ConfigStore(harness.ctx)
  const store = new HostStore(harness.ctx, () => config.effectiveRules())
  const capability = bindingCapability({ methods: ['dashboard'] })
  return { sweep: new FastSweep(harness.ctx, config, store, { agent: () => capability }), harness }
}

function overviews(harness: ReturnType<typeof moduleHarness>): OpenWrtOverview[] {
  return harness.emit.mock.calls
    .filter((call) => call[0] === 'overview')
    .map((call) => call[1] as OpenWrtOverview)
}

describe('collector health on the overview stream', () => {
  it('publishes a healthy verdict with the numbers it produced', async () => {
    const agent = fakeAgent()
    const { sweep, harness } = newSweep((command) => agent.answer(command) ?? ok(''))

    await sweep.run()

    const health = overviews(harness).at(-1)?.health
    expect(health).toMatchObject({ fastOk: true, slowOk: true, dumpOk: true, hookOk: true })
    expect(health?.lastFastT).toBeGreaterThan(0)
    expect(health?.lastError).toBe('')
  })

  it('re-pushes the last numbers marked stale when the router stops answering', async () => {
    let fail = false
    const agent = fakeAgent()
    const { sweep, harness } = newSweep((command) => {
      if (fail) throw new Error('ssh channel closed')
      return agent.answer(command) ?? ok('')
    })

    await sweep.run()
    fail = true
    await sweep.run()

    const pushed = overviews(harness)
    expect(pushed).toHaveLength(2)
    // Same sample, now carrying the reason it stopped moving.
    expect(pushed[1].t).toBe(pushed[0].t)
    expect(pushed[1].health.fastOk).toBe(false)
    expect(pushed[1].health.lastError).toContain('ssh channel closed')
  })

  it('reports only once per failure streak, and recovers on the next good tick', async () => {
    let fail = true
    const agent = fakeAgent()
    const { sweep, harness } = newSweep((command) => {
      if (fail) throw new Error('ssh channel closed')
      return agent.answer(command) ?? ok('')
    })

    // Nothing has ever been published, so there is no payload to re-push: an
    // invented one would read as a router reporting zero of everything.
    await sweep.run()
    expect(overviews(harness)).toHaveLength(0)

    fail = false
    await sweep.run()
    fail = true
    await sweep.run()
    await sweep.run()

    const pushed = overviews(harness)
    expect(pushed.map((overview) => overview.health.fastOk)).toEqual([true, false])
  })
})

describe('router reboot notices', () => {
  it('reports a reboot even when the model half fails on the same tick', async () => {
    // The reconcile (`onSample`) needs nothing from the model half; the
    // reboot notice needs nothing from it either. Before T83 the two were
    // gated on the same shell sentinel (`===RULESOK===`) and a failed one
    // silenced both - the one sample that most needed explaining.
    let uptime = 4_000
    const onRouterReboot = vi.fn()
    const agent = fakeAgent({ overview: agentOverview({ sys: { uptimeSec: uptime } }) })
    agent.on('interfaces', () => ({ code: 1, stdout: '', stderr: 'Command failed: Not found' }))
    const capability = bindingCapability({ methods: ['dashboard'] })
    const harness = moduleHarness('openwrt', (command) => agent.answer(command) ?? ok(''), {
      config: sharedModuleConfig(null)
    })
    const config = new ConfigStore(harness.ctx)
    const store = new HostStore(harness.ctx, () => config.effectiveRules())
    const sweep = new FastSweep(harness.ctx, config, store, { agent: () => capability, onRouterReboot })

    await sweep.run()
    uptime = 12
    agent.state.overview = agentOverview({ sys: { uptimeSec: uptime } })
    await sweep.run()

    expect(onRouterReboot).toHaveBeenCalledTimes(1)
    // The old bare-string emit on an undeclared event: the `log` block routes
    // by `{ id, data }`, so the renderer dropped it and nobody ever saw it.
    expect(harness.emit.mock.calls.some((call) => call[0] === 'bindingLog')).toBe(false)
  })

  it('puts the reboot in the module event trail', async () => {
    let uptime = 4_000
    const agent = fakeAgent({ overview: agentOverview({ sys: { uptimeSec: uptime } }) })
    const harness = moduleHarness(
      'openwrt',
      (command) =>
        isBootstrapCommand(command)
          ? ok(routerBootstrapOutput({ agent: DASHBOARD_AGENT_INFO }))
          : (agent.answer(command) ?? ok('')),
      { config: sharedModuleConfig(null) }
    )
    const runtime = activate(harness.ctx)
    runtime.applyPollers?.()
    await settle()

    await harness.ticks[0]()
    uptime = 12
    agent.state.overview = agentOverview({ sys: { uptimeSec: uptime } })
    await harness.ticks[0]()

    const rows = harness.handlers.get('eventRows')?.('router') as Array<{
      kind: string
      text: string
    }>
    expect(rows.map((row) => row.kind)).toEqual(['reboot'])
    expect(rows[0].text).toContain('reboot')
    runtime.dispose?.()
    harness.revoke()
    expect(harness.afterStopCalls).toEqual([])
  })
})

describe('job steps that finished but not cleanly', () => {
  function jobStore(): JobStore & { data: JobHistoryData } {
    const data: JobHistoryData = { jobs: [] }
    return {
      data,
      read: () => data,
      update: <TResult>(mutate: (value: JobHistoryData) => TResult): TResult => mutate(data)
    }
  }

  it('marks a warning step without failing the job', async () => {
    const store = jobStore()
    const jobs = new Jobs({ emit: () => {}, log: () => {} }, store)

    jobs.start({
      kind: 'pppoe-create',
      label: 'Create batch Home',
      items: [
        { name: 'Apply chunk 1/1', run: async () => {} },
        {
          name: 'Configure firewall zone bmwanpool',
          run: async () => ({ warning: 'Firewall reload produced no nft rule for pppoe-pd' })
        },
        { name: 'Verify interfaces', run: async () => 'all 2 up' }
      ]
    })
    await settle()

    const [finished] = store.data.jobs
    expect(finished.state).toBe('done')
    expect(finished.failed).toBe(0)
    expect(finished.items.map((item) => item.status)).toEqual(['ok', 'warning', 'ok'])
    expect(finished.items[1].message).toContain('no nft rule')
    expect(finished.items[2].message).toBe('all 2 up')
  })

  it('times each step so a stalled one is visible while it runs', async () => {
    const store = jobStore()
    const jobs = new Jobs({ emit: () => {}, log: () => {} }, store)

    jobs.start({ kind: 'test', label: 'One step', items: [{ name: 'Step', run: async () => {} }] })
    await settle()

    const item = store.data.jobs[0].items[0]
    expect(item.startedAt).toBeGreaterThan(0)
    expect(typeof item.ms).toBe('number')
  })

  it('keeps warnings when a long job is trimmed to its cap', () => {
    const items = Array.from({ length: 40 }, (_, idx) => ({
      idx,
      name: `Step ${idx}`,
      status: idx === 39 ? ('warning' as const) : ('ok' as const)
    }))
    const job = {
      id: 'j1',
      kind: 'pppoe-create',
      label: 'Create',
      state: 'done',
      startedAt: 1,
      finishedAt: 2,
      total: 40,
      done: 40,
      failed: 0,
      progressPct: 100,
      items
    } as unknown as FinishedJob

    const trimmed = trimFinishedJob(job)

    expect(trimmed.items).toHaveLength(30)
    expect(trimmed.items.some((item) => item.status === 'warning')).toBe(true)
    // Display order is restored after the ranked selection.
    expect(trimmed.items.map((item) => item.idx)).toEqual(
      [...trimmed.items.map((item) => item.idx)].sort((a, b) => a - b)
    )
  })

  it('loads a warning step back out of persisted history', () => {
    const harness = moduleHarness('openwrt', () => ok(''), {
      hostData: {
        version: 1,
        jobs: [
          {
            id: 'j1',
            kind: 'pppoe-create',
            label: 'Create batch Home',
            state: 'done',
            startedAt: 1,
            finishedAt: 2,
            total: 1,
            done: 1,
            failed: 0,
            progressPct: 100,
            items: [{ idx: 0, name: 'Configure firewall zone', status: 'warning', startedAt: 5, ms: 3 }]
          }
        ]
      }
    })

    const stored = new HostStore(harness.ctx, () => DEFAULT_RULES).read().jobs[0]

    expect(stored.items[0]).toMatchObject({ status: 'warning', startedAt: 5, ms: 3 })
  })
})

describe('a router that becomes usable without reconnecting', () => {
  /** A 2.6.0 agent, so `bm.agent readiness` is asked and answers for the router. */
  const AGENT_INFO = { release: '2.6.0', apiVersion: 3, schema: 2, dataSchema: 2, provides: [], methods: ['info', 'readiness'] }

  it('starts the collector once the missing command appears', async () => {
    let netifdPresent = false
    const agent = fakeAgent()
    // netifd missing is exactly what the router's own `bm/agent/model/readiness.uc`
    // reports as blocked: a required command absent from `CORE_TOOLS`.
    agent.on('readiness', () =>
      netifdPresent
        ? healthyReadiness()
        : healthyReadiness({
            state: 'blocked',
            problem: 'This router is missing required command(s): netifd.',
            facts: { tools: ['ubus', 'uci', 'ip', 'fw4', 'nft', 'logread', 'pppd', 'dnsmasq', 'apk'] }
          })
    )
    const harness = moduleHarness(
      'openwrt',
      (command) => {
        if (isBootstrapCommand(command)) return ok(routerBootstrapOutput({ agent: AGENT_INFO }))
        return agent.answer(command) ?? ok('')
      },
      { config: sharedModuleConfig(null) }
    )
    const runtime = activate(harness.ctx)

    runtime.applyPollers?.()
    await settle()
    // netifd is missing, so there is nothing to poll - and the verdict is
    // latched so the probe does not re-run on every tab switch.
    expect(harness.pollers[0].start).not.toHaveBeenCalled()

    netifdPresent = true
    await runtime.refreshSlow?.('openwrt')
    await settle()

    // Until this reset, `applied` still held the blocked verdict: the module
    // sat idle on a ready router until the next reconnect or manual check.
    expect(harness.pollers[0].start).toHaveBeenCalledTimes(1)
    runtime.dispose?.()
    harness.revoke()
    expect(harness.afterStopCalls).toEqual([])
  })
})

// A member the record carries and the router does not is the daemon's own
// `unwritten` status now - the row list is built from the pool record on the
// router, and its separation from a deliberate stop is proved in the ucode
// probes and in openwrt-hot-path.test.ts.
