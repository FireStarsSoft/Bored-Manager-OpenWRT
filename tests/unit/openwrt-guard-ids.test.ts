import { describe, expect, it } from 'vitest'
import type { ModuleContext, ModuleExecResult } from '@shared/modules'
import {
  guardedJobs,
  wanbindInstanceSet,
  wanbindReconcile,
  wanbindSettingsSet,
  type AgentDeps,
  type JobStarter
} from '../../openwrt/main/agent'
import type { JobSpec, OpenWrtJob } from '../../openwrt/main/jobs'
import type { AgentCapability } from '../../openwrt/main/probe'
import { fakeAgent, type AgentDaemon } from '../helpers/agent'
import { bindingCapability, fakeWanbind, type WanbindDaemon } from '../helpers/wanbind'

/**
 * The guard id a job's writes carry, and the confirm a single write owes.
 *
 * Two halves of one rule, and both of them are about a router that ANSWERS
 * rather than about this module's own bookkeeping:
 *
 *   inside a job   the module armed the guard, so every write it makes has to
 *                  JOIN that snapshot. Without the id the daemon reads the
 *                  write as a new change under the `auto` policy, asks the
 *                  agent to arm a second guard, is told one is already armed -
 *                  and REFUSES the write. A job that armed a safety net could
 *                  not then do the work it armed it for.
 *   outside one    the daemon arms its own, hands the record back on the reply,
 *                  and nothing else is going to confirm it. Left alone the
 *                  router puts back the configuration it had - network,
 *                  firewall, dhcp - about two minutes after a change somebody
 *                  watched succeed.
 *
 * And the key is sent only where the object declares it. ubus refuses the WHOLE
 * call for an undeclared argument, so a `guard` sent to a 2.5.0 daemon is not a
 * weaker write, it is no write at all.
 */

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

function contextOver(daemons: Array<{ answer(command: string): ModuleExecResult | null }>): {
  ctx: ModuleContext
  commands: string[]
} {
  const commands: string[] = []
  const ctx = {
    connected: true,
    exec: async (command: string) => {
      commands.push(command)
      for (const daemon of daemons) {
        const answered = daemon.answer(command)
        if (answered) return answered
      }
      return ok('')
    },
    log: () => {}
  } as unknown as ModuleContext
  return { ctx, commands }
}

/** A router carrying packages 2.6.0: `bm.wanbind` at apiVersion 4. */
function modern(agent: AgentDaemon, over: Partial<AgentCapability> = {}): AgentCapability {
  return bindingCapability({
    release: '2.6.0',
    canGuard: true,
    methods: agent.state.methods,
    features: [
      { name: 'bm-wanbind', version: '2.6.0', apiVersion: 4, provides: ['binding', 'direct'] }
    ],
    ...over
  })
}

/** The plain runner the wrapper wraps: it just runs the items in order. */
function runner(): { starter: JobStarter; started: JobSpec[]; ran: Promise<void>[] } {
  const started: JobSpec[] = []
  const ran: Promise<void>[] = []
  const starter: JobStarter = {
    busy: false,
    list: () => [],
    start: (spec: JobSpec): OpenWrtJob => {
      started.push(spec)
      ran.push(
        (async () => {
          for (const item of spec.items) await item.run(() => false)
          await spec.onFinished?.({
            id: 'job_1',
            kind: spec.kind,
            label: spec.label,
            state: 'done',
            startedAt: 0,
            finishedAt: 0,
            total: spec.items.length,
            done: spec.items.length,
            failed: 0,
            progressPct: 100,
            items: []
          })
        })()
      )
      return {
        id: 'job_1',
        kind: spec.kind,
        label: spec.label,
        state: 'running',
        startedAt: 0,
        total: spec.items.length,
        done: 0,
        failed: 0,
        progressPct: 0,
        items: []
      }
    }
  }
  return { starter, started, ran }
}

/**
 * One guarded job whose only work is a `settings_set`, driven end to end.
 *
 * `binding-prepare` is on the wrapper's own list of kinds worth arming for, so
 * this is the shape every real binding job has: arm, write, confirm.
 */
async function guardedWrite(options: {
  wanbindApi?: number
  daemon?: WanbindDaemon
}): Promise<{ agent: AgentDaemon; daemon: WanbindDaemon; commands: string[] }> {
  const agent = fakeAgent({ release: '2.6.0' })
  // The daemon reaches the agent's own guard record, the way it does on a
  // router: without it a join would be measured against nothing and every
  // write in the job would be refused as a mismatch, which is a shape no test
  // below would have noticed.
  const daemon =
    options.daemon ??
    fakeWanbind({ apiVersion: options.wanbindApi ?? 4, guard: agent.guardBus('auto') })
  const { ctx, commands } = contextOver([agent, daemon])
  const capability = modern(agent, {
    features: [
      {
        name: 'bm-wanbind',
        version: '2.6.0',
        apiVersion: options.wanbindApi ?? 4,
        provides: ['binding', 'direct']
      }
    ]
  })

  const { starter, ran } = runner()
  const deps: AgentDeps = { ctx, capability: () => capability }
  const jobs = guardedJobs(starter, deps)
  const writeDeps: AgentDeps = { ...deps, guard: () => jobs.guard?.() ?? '' }

  jobs.start({
    kind: 'binding-prepare',
    label: 'Prepare',
    onError: 'abort',
    items: [
      {
        name: 'Write the settings',
        run: async () => {
          await wanbindSettingsSet(writeDeps, { interval: 30 })
        }
      }
    ]
  })
  await Promise.all(ran)
  return { agent, daemon, commands }
}

describe('a write inside a job that armed a guard', () => {
  it('joins the snapshot the job armed', async () => {
    const { agent, daemon } = await guardedWrite({})

    const armed = agent.payloads('guard_arm').at(-1)
    expect(armed).toMatchObject({ reason: 'binding-prepare' })
    // The daemon was told which guard this write belongs to, by id.
    const write = daemon.payloads('settings_set').at(-1)
    expect(write?.guard).toBe('guard-1')
    // And it was let in on that id rather than refused as a mismatch, so the
    // change actually happened.
    expect(daemon.state.settings.interval).toBe(30)
    // Confirmed once, by the job, at the end. Not by the write itself: the
    // items after it have not run yet, and confirming a guard from inside one
    // of them would keep half a change.
    expect(agent.count('guard_confirm')).toBe(1)
  })

  it('sends nothing at all to a daemon that does not declare the key', async () => {
    // `bm.wanbind` gained `guard` at apiVersion 4. The 2.5.0 daemon's template
    // has no such argument, and ubus answers INVALID_ARGUMENT for the whole
    // call - so this is not a write that loses its safety net, it is a write
    // that does not happen.
    const { daemon: answered } = await guardedWrite({ wanbindApi: 3 })

    const write = answered.payloads('settings_set').at(-1)
    expect(write).toBeDefined()
    expect(write).not.toHaveProperty('guard')
    // And the write landed. A key this daemon has no template for would have
    // been refused outright - status 2, the whole call - which is the failure
    // this gate exists to keep out of a compatibility matrix.
    expect(answered.state.settings.interval).toBe(30)
  })

  it('sends no guard at all on a verb that does not take one', async () => {
    // `reconcile` is not on §5.2's arming list and its template has no `guard`
    // key. A job that sent one to it would have the whole call refused by ubus,
    // which is how a safety net turns into a broken pass.
    const agent = fakeAgent({ release: '2.6.0' })
    const daemon = fakeWanbind({ apiVersion: 4, guard: agent.guardBus('auto') })
    const { ctx } = contextOver([agent, daemon])
    const capability = modern(agent)
    const { starter, ran } = runner()
    const deps: AgentDeps = { ctx, capability: () => capability }
    const jobs = guardedJobs(starter, deps)
    const writeDeps: AgentDeps = { ...deps, guard: () => jobs.guard?.() ?? '' }

    jobs.start({
      kind: 'binding-prepare',
      label: 'Prepare',
      onError: 'abort',
      items: [{ name: 'Run a pass', run: async () => { await wanbindReconcile(writeDeps) } }]
    })
    await Promise.all(ran)

    expect(daemon.payloads('reconcile').at(-1)).not.toHaveProperty('guard')
  })

  it('stops carrying the id once the job has ended', async () => {
    const agent = fakeAgent({ release: '2.6.0' })
    const daemon = fakeWanbind({ apiVersion: 4, guard: agent.guardBus('auto') })
    const { ctx } = contextOver([agent, daemon])
    const capability = modern(agent)
    const { starter, ran } = runner()
    const deps: AgentDeps = { ctx, capability: () => capability }
    const jobs = guardedJobs(starter, deps)

    expect(jobs.guard?.()).toBe('')
    let inside = ''
    jobs.start({
      kind: 'binding-prepare',
      label: 'Prepare',
      onError: 'abort',
      items: [
        {
          name: 'Look',
          run: async () => {
            inside = jobs.guard?.() ?? ''
          }
        }
      ]
    })
    await Promise.all(ran)

    expect(inside).toBe('guard-1')
    // Cleared, so the next job's writes cannot send a snapshot id the router
    // has never heard of - which it would refuse, every one of them.
    expect(jobs.guard?.()).toBe('')
  })

  it('clears the id when a job aborts before its confirm', async () => {
    const agent = fakeAgent({ release: '2.6.0' })
    const daemon = fakeWanbind({ apiVersion: 4 })
    const { ctx } = contextOver([agent, daemon])
    const capability = modern(agent)
    const started: JobSpec[] = []
    const starter: JobStarter = {
      busy: false,
      list: () => [],
      start: (spec) => {
        started.push(spec)
        return {
          id: 'job_1',
          kind: spec.kind,
          label: spec.label,
          state: 'running',
          startedAt: 0,
          total: spec.items.length,
          done: 0,
          failed: 0,
          progressPct: 0,
          items: []
        }
      }
    }
    const jobs = guardedJobs(starter, { ctx, capability: () => capability })

    jobs.start({
      kind: 'binding-prepare',
      label: 'Prepare',
      onError: 'abort',
      items: [{ name: 'Fails', run: async () => { throw new Error('no') } }]
    })
    const spec = started[0]!
    // The arm item, then the failing item - and then the runner stops, which is
    // what `onError: 'abort'` means. The confirm item never runs.
    await spec.items[0]!.run(() => false)
    expect(jobs.guard?.()).toBe('guard-1')
    await expect(spec.items[1]!.run(() => false)).rejects.toThrow('no')
    await spec.onFinished?.({
      id: 'job_1',
      kind: 'binding-prepare',
      label: 'Prepare',
      state: 'failed',
      startedAt: 0,
      finishedAt: 0,
      total: 3,
      done: 1,
      failed: 1,
      progressPct: 33,
      items: []
    })

    expect(jobs.guard?.()).toBe('')
  })
})

describe('a write with no job around it', () => {
  it('confirms the guard the daemon armed by itself', async () => {
    // The router's policy is `auto`, so the daemon arms one of its own and
    // hangs the record off the reply. Nobody else is going to confirm it.
    const agent = fakeAgent({ release: '2.6.0' })
    const daemon = fakeWanbind({ apiVersion: 4, guard: agent.guardBus('auto') })
    const { ctx } = contextOver([agent, daemon])
    const capability = modern(agent)

    const reply = await wanbindInstanceSet(
      { ctx, capability: () => capability },
      'bmi_home',
      { lan: 'lan', carrier: 'eth1' }
    )

    expect(reply.ok).toBe(true)
    expect(reply.warning).toBeUndefined()
    expect(agent.count('guard_confirm')).toBe(1)
  })

  it('says so when the confirm does not land, and still reports the write', async () => {
    const agent = fakeAgent({ release: '2.6.0' })
    agent.on('guard_confirm', () => ({ code: 1, stdout: '', stderr: 'Command failed: Connection failed' }))
    const daemon = fakeWanbind({ apiVersion: 4, guard: agent.guardBus('auto') })
    const logged: string[] = []
    const { ctx } = contextOver([agent, daemon])
    ;(ctx as unknown as { log: (line: string) => void }).log = (line) => logged.push(line)
    const capability = modern(agent)

    const reply = await wanbindSettingsSet({ ctx, capability: () => capability }, { interval: 30 })

    // The write happened. Reporting it as a failure would invite somebody to
    // make the same change again, on a router that is about to undo it.
    expect(reply.ok).toBe(true)
    expect(reply.warning).toContain('put back the configuration it had')
    expect(logged.join(' ')).toContain('confirm did not land')
  })

  it('leaves a daemon that armed nothing alone', async () => {
    const agent = fakeAgent({ release: '2.6.0' })
    const daemon = fakeWanbind({ apiVersion: 4 })
    const { ctx } = contextOver([agent, daemon])
    const capability = modern(agent)

    await wanbindSettingsSet({ ctx, capability: () => capability }, { interval: 30 })

    expect(agent.count('guard_confirm')).toBe(0)
  })
})
