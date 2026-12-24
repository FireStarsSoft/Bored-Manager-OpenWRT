import { describe, expect, it, vi } from 'vitest'

import { ask, guardArgs, run, supports, version } from './run'
import { UbusError } from './ubus'

vi.mock('./client.gen', () => ({
  SINCE: { 'bm.agent': { info: 3, fresh: 4 } },
  GUARD: { 'bm.agent': { tune_set: 4, never_recorded: null } }
}))

describe('ask()', () => {
  it('resolves ok with the reply, an absent reply read as {}', async () => {
    await expect(ask(async () => ({ release: '2.6.0' }), {})).resolves.toEqual({ ok: true, data: { release: '2.6.0' } })
    await expect(ask(async () => undefined, {})).resolves.toEqual({ ok: true, data: {} })
  })

  it('never rejects: a rejected call and a synchronous throw both come back as a sentence', async () => {
    const rejected = await ask(async () => Promise.reject(new UbusError('status', 7, 'bm.agent', 'info', '')), {})
    expect(rejected).toMatchObject({ ok: false, error: 'The router took too long to answer.' })
    const thrown = await ask(() => {
      throw new UbusError('network', null, 'bm.agent', 'info', '')
    }, {})
    expect(thrown).toMatchObject({ ok: false, error: 'The router did not answer. The connection may have gone.' })
  })
})

describe('run()', () => {
  it('is done when the router did it, refused when it answered ok:false, failed when no answer came', async () => {
    await expect(run(async () => ({ ok: true }), {})).resolves.toEqual({ status: 'done', data: { ok: true } })
    const refused = await run(async () => ({ ok: false, reason: 'No.', findings: [{ level: 'error', label: 'why' }] }), {})
    expect(refused).toMatchObject({ status: 'refused', refusal: { sentence: 'No.', errors: ['why'] } })
    const failed = await run(async () => Promise.reject(new UbusError('rpc', -32002, 'bm.agent', 'x', '')), {})
    expect(failed).toMatchObject({ status: 'failed', error: expect.stringContaining('new sign-in') })
  })

  it('arms the guard only on a method of the list, for a router that reports a policy and carries the key', async () => {
    const fn = vi.fn(async (_args: object) => ({ ok: true }))
    const confirm = vi.fn(async () => undefined)
    await run(fn, { value: 1 }, { guard: { object: 'bm.agent', method: 'tune_set', info: { apiVersion: 4, guardPolicy: 'off' }, confirm } })
    expect(fn).toHaveBeenLastCalledWith({ value: 1, guard: 'arm' })
    await run(fn, { value: 1 }, { guard: { object: 'bm.agent', method: 'tune_set', info: { apiVersion: 3, guardPolicy: 'off' }, confirm } })
    expect(fn).toHaveBeenLastCalledWith({ value: 1 })
    await run(fn, { value: 1 }, { guard: { object: 'bm.agent', method: 'tune_set', info: { apiVersion: 4 }, confirm } })
    expect(fn).toHaveBeenLastCalledWith({ value: 1 })
    await run(fn, { value: 1 }, { guard: { object: 'bm.agent', method: 'info', info: { apiVersion: 9, guardPolicy: 'off' }, confirm } })
    expect(fn).toHaveBeenLastCalledWith({ value: 1 })
    expect(confirm).not.toHaveBeenCalled()
  })

  it('confirms only after a reply that says it armed, and a failed confirm leaves the change done but unconfirmed', async () => {
    const confirm = vi.fn(async () => undefined)
    const guard = { object: 'bm.agent', method: 'tune_set', info: { apiVersion: 4, guardPolicy: 'auto' }, confirm }
    await run(async () => ({ ok: true, guard: { armed: false } }), {}, { guard })
    expect(confirm).not.toHaveBeenCalled()
    await run(async () => ({ ok: true, guard: { armed: true } }), {}, { guard })
    expect(confirm).toHaveBeenCalledTimes(1)
    const lost = await run(async () => ({ ok: true, guard: { armed: true } }), {}, {
      guard: { ...guard, confirm: async () => Promise.reject(new UbusError('network', null, 'bm.agent', 'guard_confirm', '')) }
    })
    expect(lost).toMatchObject({ status: 'done', unconfirmed: 'The router did not answer. The connection may have gone.' })
  })
})

describe('guardArgs()', () => {
  it('sends nothing for a method whose guardSince was not recorded', () => {
    expect(guardArgs('bm.agent', 'never_recorded', { apiVersion: 9, guardPolicy: 'auto' })).toEqual({})
  })
})

describe('version() and supports()', () => {
  it('reads an integer apiVersion and nothing else', () => {
    expect(version({ apiVersion: 3 })).toBe(3)
    expect(version({ apiVersion: '3' })).toBeNull()
    expect(version(null)).toBeNull()
  })

  it('believes methods[] over the version whenever the router publishes it', () => {
    expect(supports({ apiVersion: 3, methods: ['info'] }, 'bm.agent', 'fresh')).toBe(false)
    expect(supports({ apiVersion: 1, methods: ['fresh'] }, 'bm.agent', 'fresh')).toBe(true)
  })

  it('falls back to the contract since, >= not >, and is false for a method the client does not carry', () => {
    expect(supports({ apiVersion: 4 }, 'bm.agent', 'fresh')).toBe(true)
    expect(supports({ apiVersion: 3 }, 'bm.agent', 'fresh')).toBe(false)
    expect(supports({ apiVersion: 9 }, 'bm.agent', 'unknown')).toBe(false)
    expect(supports(null, 'bm.agent', 'info')).toBe(false)
  })
})
