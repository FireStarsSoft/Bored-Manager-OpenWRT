import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it, vi } from 'vitest'
import type { ModuleCheckReport } from '@shared/check'
import type { ModuleExecResult } from '@shared/modules'
import activate from '../../openwrt/main/index'
import { INSTALL_SOURCES, isInstallSource } from '../../openwrt/main/agent/types'
import { moduleHarness, sharedModuleConfig, type ModuleHarness } from '../helpers/module-harness'
import { AGENT_INFO, isBootstrapCommand, routerBootstrapOutput } from '../helpers/router'
import { fakeAgent } from '../helpers/agent'

/**
 * The update door: `github` driving `update_check`/`update_apply` and
 * `previous` driving `update_rollback`, both over ubus rather than the SSH
 * `bmctl update` this module used to run. The two share almost everything -
 * see `agent/install.ts`'s `updateDoorItems` - so most of what is worth
 * proving is proved once for `github` (the dropped-reply poll, the failure
 * road) and once for `previous` (the answered-inline road), rather than
 * twice each.
 */

const ok = (stdout = '', stderr = '', code = 0): ModuleExecResult => ({ code, stdout, stderr })

const settle = async (rounds = 40): Promise<void> => {
  for (let index = 0; index < rounds; index++) {
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
}

/** A router modern enough to be asked to drive its own update: apiVersion 4 clears `update_apply`/`update_rollback`'s own `guardSince`. */
const READY_AGENT: Record<string, unknown> = { ...AGENT_INFO, apiVersion: 4 }

const HOST = {
  version: 1,
  nextSeq: 1,
  batches: [] as unknown[],
  instances: [] as unknown[],
  extraTables: [],
  stickyMap: [],
  events: [],
  moduleEvents: [],
  jobs: []
}

interface JobItemView {
  name: string
  status: string
  message?: string
}

interface JobView {
  id: string
  state: string
  items: JobItemView[]
}

interface Router {
  harness: ModuleHarness
  call(method: string, ...args: unknown[]): Promise<unknown>
  commands(): string[]
  dispose(): void
}

/** A router the module has probed, with whatever agent the test asked for - the same shape `openwrt-agent.test.ts`'s own `router()` builds. */
async function router(
  options: {
    agent?: Record<string, unknown> | null
    answer?: (command: string, stdin: string) => ModuleExecResult | null
  } = {}
): Promise<Router> {
  const harness = moduleHarness('openwrt', () => ok(), {
    hostData: HOST,
    config: sharedModuleConfig(null)
  })

  harness.exec.mockImplementation(async (command, execOptions) => {
    if (isBootstrapCommand(command)) {
      return ok(routerBootstrapOutput({ agent: options.agent ?? null }))
    }
    const answered = options.answer?.(command, execOptions?.stdin ?? '')
    return answered ?? ok()
  })

  const runtime = activate(harness.ctx)
  runtime.applyPollers?.()
  await settle()

  return {
    harness,
    call: async (method, ...args) => harness.handlers.get(method)?.(...args),
    commands: () => harness.exec.mock.calls.map((call) => String(call[0])),
    dispose: () => runtime.dispose?.()
  }
}

const report = (value: unknown): ModuleCheckReport => value as ModuleCheckReport
const text = (value: unknown): string =>
  report(value)
    .findings.map((finding) => `${finding.level} ${finding.label} ${finding.detail ?? ''}`)
    .join('\n')

/** The most recent `jobs` snapshot's entry for `jobId`, or undefined if none has been emitted yet. */
function latestJob(owrt: Router, jobId: string): JobView | undefined {
  const events = owrt.harness.emit.mock.calls
    .filter((call) => call[0] === 'jobs')
    .map((call) => call[1] as { jobs: JobView[] })
  return events.at(-1)?.jobs.find((job) => job.id === jobId)
}

/**
 * Advances the fake clock in small steps, checking after each one, until the
 * job stops running or `maxSeconds` of simulated time has passed. Small steps
 * rather than one large jump so a test that never finishes fails on its own
 * assertion instead of spinning through the whole 300 s guard window.
 */
async function runJobToCompletion(owrt: Router, jobId: string, maxSeconds = 60): Promise<JobView | undefined> {
  for (let second = 0; second < maxSeconds; second++) {
    const snapshot = latestJob(owrt, jobId)
    if (snapshot && snapshot.state !== 'running') return snapshot
    await vi.advanceTimersByTimeAsync(1_000)
  }
  return latestJob(owrt, jobId)
}

/**
 * A `fakeAgent()` for a router whose static probe facts (`READY_AGENT`) these
 * tests trust.
 *
 * `bm.agent readiness` is asked too, on the road every 2.6.0+ router takes -
 * and answered by `fakeAgent`'s own default, a healthy router, rather than
 * suppressed: `capabilitiesFromAgent` reads the agent capability itself off
 * the opening round trip's `boot.agent` (`judgeAgent`), never off the
 * readiness reply, so a router that answers it in full is in no tension with
 * `READY_AGENT` staying in charge of what this door sees about the agent.
 */
function doorAgent(seed: Parameters<typeof fakeAgent>[0] = {}): ReturnType<typeof fakeAgent> {
  return fakeAgent({ apiVersion: 4, release: '2.6.0', ...seed })
}

/** The "nothing has ever run" shape `update_status` answers before any job has touched this router. */
function noRecordYet(): Record<string, unknown> {
  return {
    state: null,
    step: null,
    from: '',
    to: '',
    packages: [],
    at: null,
    job: null,
    migrated: false,
    reason: null,
    detail: null,
    apkRunning: null,
    direction: null
  }
}

describe('the github source', () => {
  it('the github source checks update_check and refuses when nothing is newer', async () => {
    const daemon = doorAgent()
    daemon.on('update_check', () => ({
      ok: true,
      current: '2.6.0',
      latest: '2.6.0',
      newer: false,
      comparable: true
    }))

    const owrt = await router({ agent: READY_AGENT, answer: (command) => daemon.answer(command) })

    const result = await owrt.call('agentInstallCheck', { source: 'github' })

    expect(report(result).ok).toBe(false)
    expect(text(result)).toContain('Nothing newer to install')
    expect(text(result)).toContain('2.6.0')
    expect(daemon.count('update_check')).toBe(1)
    expect(daemon.count('update_apply')).toBe(0)
    owrt.dispose()
  })

  it('the github source refuses when the router cannot compare releases', async () => {
    const daemon = doorAgent()
    daemon.on('update_check', () => ({
      ok: true,
      current: 'not-a-version',
      latest: '2.7.0',
      newer: null,
      comparable: false
    }))

    const owrt = await router({ agent: READY_AGENT, answer: (command) => daemon.answer(command) })

    const result = await owrt.call('agentInstallCheck', { source: 'github' })

    expect(report(result).ok).toBe(false)
    expect(text(result)).toContain('could not compare its release')
    expect(text(result)).toContain('not-a-version')
    expect(text(result)).toContain('2.7.0')
    owrt.dispose()
  })

  it('the github source treats a dropped update_apply reply as started and polls update_status to done', async () => {
    const daemon = doorAgent()
    daemon.on('update_check', () => ({
      ok: true,
      current: '2.6.0',
      latest: '2.7.0',
      newer: true,
      comparable: true
    }))
    // The transport shape a dropped/timed-out ubus call takes: `ctx.exec`
    // answers a non-zero exit rather than JSON, exactly as it would for a
    // real SSH command that never got a reply.
    daemon.on('update_apply', () => ({ code: 1, stdout: '', stderr: 'Command failed: Request timed out' }))

    let statusCalls = 0
    daemon.on('update_status', (_args, state) => {
      statusCalls += 1
      if (statusCalls <= 3) return noRecordYet()
      // By the time the router can report `done`, it has also armed the
      // guard `update_apply {guard:true}` asked for - proven here by letting
      // the read-back item's `guard_confirm` find something real to confirm.
      state.guard = {
        armed: true,
        snapshot: 'guard-1',
        reason: 'update-2.7.0',
        armedAt: 1_700_000_000,
        deadline: 1_700_000_300,
        remaining: 300
      }
      return {
        state: 'done',
        step: null,
        from: '2.6.0',
        to: '2.7.0',
        packages: ['bm-agent'],
        at: 1_700_000_100,
        job: 'update-1700000100-2.7.0',
        migrated: true,
        reason: null,
        detail: null,
        apkRunning: false,
        direction: 'update'
      }
    })

    const owrt = await router({ agent: READY_AGENT, answer: (command) => daemon.answer(command) })
    const values = { source: 'github' }
    const checked = report(await owrt.call('agentInstallCheck', values))
    expect(checked.ok).toBe(true)

    vi.useFakeTimers()
    try {
      const applied = (await owrt.call('agentInstallApply', { token: checked.token, values })) as {
        ok: boolean
        data?: string
      }
      expect(applied.ok).toBe(true)

      const finished = await runJobToCompletion(owrt, applied.data ?? '')
      expect(finished?.state).toBe('done')
      const waitItem = finished?.items.find((item) => item.name === 'Wait for the router to finish')
      expect(waitItem?.status).toBe('ok')
    } finally {
      vi.useRealTimers()
    }

    expect(daemon.count('update_apply')).toBe(1)
    expect(statusCalls).toBeGreaterThanOrEqual(4)
    expect(daemon.count('guard_confirm')).toBeGreaterThanOrEqual(1)
    // Not `.includes('bmctl')`: the probe's own opening round trip carries a
    // `bmctl info --json` fallback for a router with no ubus, which has
    // nothing to do with this job. What must be gone is a standalone
    // invocation - the shape `ctx.exec('bmctl update ...')` used to take.
    expect(owrt.commands().some((command) => command.trim().startsWith('bmctl'))).toBe(false)
    owrt.dispose()
  })

  it('the github source fails with the router reason when update_status reports failed', async () => {
    const daemon = doorAgent()
    daemon.on('update_check', () => ({
      ok: true,
      current: '2.6.0',
      latest: '2.7.0',
      newer: true,
      comparable: true
    }))
    daemon.on('update_apply', () => ({ code: 1, stdout: '', stderr: 'Command failed: Request timed out' }))

    let statusCalls = 0
    daemon.on('update_status', () => {
      statusCalls += 1
      if (statusCalls <= 2) return noRecordYet()
      return {
        state: 'failed',
        step: null,
        from: '2.6.0',
        to: '2.7.0',
        packages: [],
        at: 1_700_000_050,
        job: 'update-1700000050-2.7.0',
        migrated: false,
        reason: 'apk-add-failed',
        detail: 'apk add exited 1',
        apkRunning: false,
        direction: 'update'
      }
    })

    const owrt = await router({ agent: READY_AGENT, answer: (command) => daemon.answer(command) })
    const values = { source: 'github' }
    const checked = report(await owrt.call('agentInstallCheck', values))
    expect(checked.ok).toBe(true)

    vi.useFakeTimers()
    try {
      const applied = (await owrt.call('agentInstallApply', { token: checked.token, values })) as {
        ok: boolean
        data?: string
      }
      expect(applied.ok).toBe(true)

      const finished = await runJobToCompletion(owrt, applied.data ?? '')
      // Only the "Wait" step actually failed; "Read the router back" never ran
      // (the job aborts after its first error), so the job as a whole is
      // `partial` rather than `failed` - `jobs.ts`'s own state arithmetic.
      expect(finished?.state).toBe('partial')
      const waitItem = finished?.items.find((item) => item.name === 'Wait for the router to finish')
      expect(waitItem?.status).toBe('error')
      expect(waitItem?.message).toContain('apk-add-failed')
      expect(waitItem?.message).toContain('apk add exited 1')
    } finally {
      vi.useRealTimers()
    }

    expect(owrt.commands().some((command) => command.trim().startsWith('bmctl'))).toBe(false)
    owrt.dispose()
  })

  /**
   * A `github` check that passes, then the job started under fake timers.
   *
   * The check runs on real timers, because the harness settles on
   * `setTimeout(0)`; only the job, whose waits are seconds long, needs the
   * fake clock. The caller restores real timers.
   */
  async function startedUpdate(daemon: ReturnType<typeof fakeAgent>): Promise<{ owrt: Router; jobId: string }> {
    daemon.on('update_check', () => ({ ok: true, current: '2.6.0', latest: '2.7.0', newer: true, comparable: true }))
    const owrt = await router({ agent: READY_AGENT, answer: (command) => daemon.answer(command) })
    const values = { source: 'github' }
    const checked = report(await owrt.call('agentInstallCheck', values))
    expect(checked.ok).toBe(true)
    vi.useFakeTimers()
    const applied = (await owrt.call('agentInstallApply', { token: checked.token, values })) as {
      ok: boolean
      data?: string
    }
    expect(applied.ok).toBe(true)
    return { owrt, jobId: applied.data ?? '' }
  }

  it('the github source refuses to start when the update record cannot be read', async () => {
    const daemon = doorAgent()
    // Without a baseline, the record an EARLIER update left behind - done,
    // with a job and a time of its own - would read as this one finishing.
    daemon.on('update_status', () => ({ code: 1, stdout: '', stderr: 'Command failed: Permission denied' }))

    try {
      const { owrt, jobId } = await startedUpdate(daemon)
      const finished = await runJobToCompletion(owrt, jobId)
      const ask = finished?.items.find((item) => item.name === 'Ask the router to update itself')
      expect(ask?.status).toBe('error')
      expect(ask?.message).toContain("could not read the router's update record")
      expect(daemon.count('update_apply')).toBe(0)
      expect(daemon.count('guard_confirm')).toBe(0)
      owrt.dispose()
    } finally {
      vi.useRealTimers()
    }
  })

  it('the github source fails at once when the router refuses the update call outright', async () => {
    const daemon = doorAgent()
    let statusCalls = 0
    daemon.on('update_status', () => {
      statusCalls += 1
      return noRecordYet()
    })
    // Not a timeout and not a lost link: a refusal. Nothing can have started,
    // so nothing is waited for.
    daemon.on('update_apply', () => ({ code: 1, stdout: '', stderr: 'Command failed: Permission denied' }))

    try {
      const { owrt, jobId } = await startedUpdate(daemon)
      const finished = await runJobToCompletion(owrt, jobId, 10)
      const ask = finished?.items.find((item) => item.name === 'Ask the router to update itself')
      const wait = finished?.items.find((item) => item.name === 'Wait for the router to finish')
      expect(ask?.status).toBe('error')
      expect(ask?.message).toContain('Permission denied')
      expect(wait?.status).toBe('skipped')
      // The baseline read, and not one poll after it.
      expect(statusCalls).toBe(1)
      owrt.dispose()
    } finally {
      vi.useRealTimers()
    }
  })

  it('cancelling while the router updates stops watching and sends no confirm', async () => {
    const daemon = doorAgent()
    daemon.on('update_status', () => noRecordYet())
    daemon.on('update_apply', () => ({ code: 1, stdout: '', stderr: 'Command failed: Request timed out' }))

    try {
      const { owrt, jobId } = await startedUpdate(daemon)
      await vi.advanceTimersByTimeAsync(5_000)
      await owrt.call('jobCancel', jobId)
      const finished = await runJobToCompletion(owrt, jobId, 20)
      const wait = finished?.items.find((item) => item.name === 'Wait for the router to finish')
      const readBack = finished?.items.find((item) => item.name === 'Read the router back and keep the change')
      // Cancelled, not "done": the router carries on, and nothing here waited for it.
      expect(wait?.status).toBe('cancelled')
      expect(readBack?.status).toBe('cancelled')
      expect(daemon.count('guard_confirm')).toBe(0)
      owrt.dispose()
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('the previous source', () => {
  it('the previous source drives update_rollback and confirms the guard', async () => {
    const daemon = doorAgent()
    daemon.on('update_status', () => noRecordYet())
    // Answers inline, the road the wait step skips entirely: `answered` is
    // set the moment this call returns `ok`, so `update_status` is never
    // polled for this job.
    daemon.on('update_rollback', (_args, state) => {
      state.guard = {
        armed: true,
        snapshot: 'guard-rb',
        reason: 'rollback',
        armedAt: 1_700_000_000,
        deadline: 1_700_000_300,
        remaining: 300
      }
      return {
        ok: true,
        packages: ['bm-agent'],
        guard: { snapshot: 'guard-rb', deadline: 1_700_000_300, timeout: 300 },
        migrated: false,
        job: 'update-1700000060-previous',
        recorded: true
      }
    })

    const owrt = await router({ agent: READY_AGENT, answer: (command) => daemon.answer(command) })
    const values = { source: 'previous' }
    const checked = report(await owrt.call('agentInstallCheck', values))
    expect(checked.ok).toBe(true)

    vi.useFakeTimers()
    try {
      const applied = (await owrt.call('agentInstallApply', { token: checked.token, values })) as {
        ok: boolean
        data?: string
      }
      expect(applied.ok).toBe(true)

      const finished = await runJobToCompletion(owrt, applied.data ?? '')
      expect(finished?.state).toBe('done')
      const waitItem = finished?.items.find((item) => item.name === 'Wait for the router to finish')
      expect(waitItem?.status).toBe('ok')
    } finally {
      vi.useRealTimers()
    }

    expect(daemon.count('update_rollback')).toBe(1)
    expect(daemon.payloads('update_rollback')[0]).toMatchObject({ guard: 'arm', timeout: 300 })
    // The WORD, not the bool: `guard` is a string on these two verbs from agent
    // apiVersion 4 (T84), and this fake router is at 4. A 2.x agent gets `true`,
    // which is the case the next test covers.
    // Once for the check's own "what did the router last do" read, once more
    // for the job's baseline before it calls `update_rollback` - and no third
    // time, because that call answers inline and the wait step never polls.
    expect(daemon.count('update_status')).toBe(2)
    // §5.2's T85 sentence, asserted where the door actually runs: a 3.7.0
    // write against a 3.0.0 agent under `auto` leaves nothing counting down.
    // The confirm here is the door's own - `update_rollback`'s reply carries
    // `arm()`'s record, which has no `armed` field, so `objectCall`'s
    // auto-confirm never sees one to act on.
    expect(daemon.count('guard_confirm')).toBeGreaterThanOrEqual(1)
    expect(daemon.state.guard.armed).toBe(false)
    expect(owrt.commands().some((command) => command.trim().startsWith('bmctl'))).toBe(false)
    owrt.dispose()
  })

  it('an agent below apiVersion 4 is sent the bool guard, not the word', async () => {
    // The cut-over renamed the value, not the meaning. A router still on
    // packages 2.x declares apiVersion 3, where `guard` is a bool - sending it
    // the word would be refused for the type by ubus before any handler ran,
    // and the update would not start at all.
    const daemon = doorAgent({ apiVersion: 3, release: '2.7.0' })
    daemon.on('update_status', () => noRecordYet())
    daemon.on('update_rollback', () => ({
      ok: true,
      packages: ['bm-agent'],
      migrated: false,
      job: 'update-1700000060-previous',
      recorded: true
    }))

    const owrt = await router({
      agent: { ...AGENT_INFO, apiVersion: 3 },
      answer: (command) => daemon.answer(command)
    })
    const values = { source: 'previous' }
    const checked = report(await owrt.call('agentInstallCheck', values))
    expect(checked.ok).toBe(true)

    vi.useFakeTimers()
    try {
      const applied = (await owrt.call('agentInstallApply', { token: checked.token, values })) as {
        ok: boolean
        data?: string
      }
      expect(applied.ok).toBe(true)
      await runJobToCompletion(owrt, applied.data ?? '')
    } finally {
      vi.useRealTimers()
    }

    expect(daemon.payloads('update_rollback')[0]).toMatchObject({ guard: true })
    owrt.dispose()
  })

  it('the previous source is offered and counted as the fifth source', async () => {
    expect(INSTALL_SOURCES).toHaveLength(5)
    expect(INSTALL_SOURCES).toContain('previous')
    expect(isInstallSource('previous')).toBe(true)
    expect(INSTALL_SOURCES).toEqual(['pinned', 'github', 'bundle', 'path', 'previous'])

    const settingsPath = fileURLToPath(new URL('../../openwrt/ui/pages/settings.json', import.meta.url))
    const settings: unknown = JSON.parse(readFileSync(settingsPath, 'utf8'))
    const sourceField = findNode(
      settings,
      (node) => node.key === 'source' && node.input === 'select'
    ) as { options?: Array<{ value: string; label: string }> } | null

    expect(sourceField).not.toBeNull()
    const values = sourceField?.options?.map((option) => option.value) ?? []
    expect(values).toEqual(['pinned', 'github', 'bundle', 'path', 'previous'])
    expect(sourceField?.options?.at(-1)).toMatchObject({
      value: 'previous',
      label: 'The set this router ran before its last update'
    })

    // And the module actually reaches the real `previous` branch rather than
    // "Pick where the packages should come from" - the check for an unknown
    // source name.
    const owrt = await router({ agent: READY_AGENT })
    const result = await owrt.call('agentInstallCheck', { source: 'previous' })
    expect(report(result).ok).toBe(true)
    expect(text(result)).toContain('reinstalls the package set it kept')
    owrt.dispose()
  })
})

/** The first node in a JSON page spec for which `match` is true, depth-first. */
function findNode(
  value: unknown,
  match: (node: Record<string, unknown>) => boolean
): Record<string, unknown> | null {
  if (Array.isArray(value)) {
    for (const entry of value) {
      const found = findNode(entry, match)
      if (found) return found
    }
    return null
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>
    if (match(record)) return record
    for (const key of Object.keys(record)) {
      const found = findNode(record[key], match)
      if (found) return found
    }
  }
  return null
}
