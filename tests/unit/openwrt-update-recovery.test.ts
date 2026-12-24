import { afterEach, describe, expect, it, vi } from 'vitest'
import { agentCall, objectCall, type AgentDeps } from '../../openwrt/main/agent/client'
import { updateDoorFor } from '../../openwrt/main/agent/update-door'
import type { AgentRuntime } from '../../openwrt/main/agent/types'
import { agentFactsFrom } from '../../openwrt/main/probe/bootstrap'
import { judgeAgent } from '../../openwrt/main/probe/readiness'
import type { AgentCapability } from '../../openwrt/main/probe/types'
import { moduleHarness } from '../helpers/module-harness'

const ok = (body: unknown) => ({ code: 0, stdout: JSON.stringify(body), stderr: '' })
const capability = (release: string, apiVersion: number) => judgeAgent(agentFactsFrom(JSON.stringify({
  name: 'bm-agent', release, apiVersion, schema: 3, dataSchema: 3,
  provides: [], features: [], guard: { armed: false }
})))
const oldAgent = () => capability('2.4.1', 3)
const previousRecord = { job: 'old-job', at: 100, direction: 'rollback', state: 'done' }
const finishedRecord = { job: 'new-job', at: 101, direction: 'rollback', state: 'done', running: '2.4.1' }

function transition(exitCode = 7) {
  const harness = moduleHarness('openwrt', () => ok({}))
  let agent = capability('3.0.0', 4)
  let started = false
  let record = finishedRecord
  let reads = 0
  let confirms = 0
  harness.exec.mockImplementation(async command => {
    if (command.includes(' update_status ')) {
      reads++
      return ok(started ? record : previousRecord)
    }
    if (command.includes(' update_rollback ')) {
      if (exitCode === 7 || exitCode === 10) {
        started = true
        // A background probe refreshes readiness while the package job runs.
        agent = oldAgent()
      }
      return { code: exitCode, stdout: '', stderr: '' }
    }
    if (command.includes(' guard_confirm ')) {
      confirms++
      return ok({ ok: true })
    }
    throw new Error(`unexpected call: ${command}`)
  })
  const runtime = { deps: {
    ctx: harness.ctx, agent: () => agent,
    reprobe: vi.fn(async () => ({ agent }))
  } } as unknown as AgentRuntime
  return {
    harness, runtime, items: updateDoorFor(runtime, 'previous'),
    agent: () => agent, reads: () => reads, confirms: () => confirms,
    setAgent: (next: AgentCapability) => { agent = next },
    setRecord: (next: typeof finishedRecord) => { record = next }
  }
}

afterEach(() => vi.useRealTimers())

describe('finishing a rollback across the management floor', () => {
  it.each([
    { code: 7, name: 'follows a silent ubus timeout and confirms a fresh legacy rollback' },
    { code: 10, name: 'follows a lost ubus connection and confirms a fresh legacy rollback' }
  ])('$name', async ({ code }) => {
    vi.useFakeTimers()
    const run = transition(code)
    await run.items[0].run(() => false)
    expect(run.agent().usable).toBe(false)
    const stopAt = Date.now() + 3000
    const waited = run.items[1].run(() => Date.now() >= stopAt).then(
      () => ({ ok: true }), error => ({ ok: false, error: error.message })
    )
    await vi.advanceTimersByTimeAsync(4000)
    expect(await waited).toEqual({ ok: true })
    const kept = run.items[2].run(() => false)
    await vi.advanceTimersByTimeAsync(12000)
    expect(await kept).toMatchObject({ warning: expect.stringContaining('2.6.0 or newer') })
    expect(run.reads()).toBe(2)
    expect(run.confirms()).toBe(1)
    // Finishing does not change global readiness or enable ordinary calls.
    expect(run.agent().usable).toBe(false)
    const ordinary = await agentCall({ ctx: run.harness.ctx, capability: run.agent }, 'guard_confirm')
    expect(ordinary.ok).toBe(false)
    expect(run.confirms()).toBe(1)
  })

  it.each([2, 3, 4, 6])('does not poll or confirm a silent ubus refusal %i', async code => {
    const run = transition(code)
    await expect(run.items[0].run(() => false)).rejects.toThrow(`ubus exited with status ${code}`)
    expect(run.reads()).toBe(1)
    expect(run.confirms()).toBe(0)
  })

  it('cannot start a new rollback from an agent already below the floor', async () => {
    const run = transition()
    run.setAgent(oldAgent())
    await expect(run.items[0].run(() => false)).rejects.toThrow('could not read')
    expect(run.harness.exec).not.toHaveBeenCalled()
  })

  it.each(['stale', 'other direction'])('does not confirm a %s completion', async kind => {
    vi.useFakeTimers()
    const run = transition()
    await run.items[0].run(() => false)
    run.setRecord(kind === 'stale'
      ? { ...finishedRecord, ...previousRecord }
      : { ...finishedRecord, direction: 'update' })
    const stopAt = Date.now() + 3000
    const wait = run.items[1].run(() => Date.now() >= stopAt)
    const rejected = expect(wait).rejects.toThrow('stopped watching')
    await vi.advanceTimersByTimeAsync(4000)
    await rejected
    expect(run.confirms()).toBe(0)
  })
})

describe('the legacy completion exception is limited to its phase', () => {
  it.each([
    ['poll', 'guard_confirm'], ['confirm', 'update_status'],
    ['poll', 'update_rollback'], ['confirm', 'update_apply'],
    ['confirm', 'guard_cancel'], ['poll', 'dashboard']
  ] as const)('refuses %s phase calling %s', async (phase, method) => {
    const harness = moduleHarness('openwrt', () => ok({}))
    const deps: AgentDeps = { ctx: harness.ctx, capability: oldAgent, completingUpdate: phase }
    expect((await agentCall(deps, method)).ok).toBe(false)
    expect((await objectCall(deps, 'bm.wanbind', 'guard_confirm')).ok).toBe(false)
    expect(harness.exec).not.toHaveBeenCalled()
  })

  it.each([
    { installed: false }, { running: false }, { apiVersion: 2 },
    { release: 'unknown' }, { release: '2.3.0' }, { schema: 0 },
    { dataSchema: 4 }, { dataSchema: null }
  ])('refuses unverified or incompatible restored facts %j', async change => {
    const harness = moduleHarness('openwrt', () => ok({}))
    const deps: AgentDeps = {
      ctx: harness.ctx, capability: () => ({ ...oldAgent(), ...change }), completingUpdate: 'confirm'
    }
    expect((await agentCall(deps, 'guard_confirm')).ok).toBe(false)
    deps.completingUpdate = 'poll'
    expect((await agentCall(deps, 'update_status')).ok).toBe(false)
    expect(harness.exec).not.toHaveBeenCalled()
  })

  it('still refuses a disconnected connection', async () => {
    const harness = moduleHarness('openwrt', () => ok({}))
    expect((await agentCall({
      ctx: { ...harness.ctx, connected: false }, capability: oldAgent, completingUpdate: 'confirm'
    }, 'guard_confirm')).ok).toBe(false)
    expect(harness.exec).not.toHaveBeenCalled()
  })
})
