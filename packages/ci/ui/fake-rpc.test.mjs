// @vitest-environment node
//
// The mock router keeps uhttpd's and rpcd's rules, because every page is
// looked at against it before any router is: a mock that let a page reach
// past the ACL, or answered a shape the contract does not have, would teach
// the pages something no router will do.

import { describe, expect, it } from 'vitest'

import { answers, armGuard } from './mock-answers.mjs'
import { checkReplyAgainstContract, createFakeRouter, EXPIRED_AFTER_MS, MOCK_LOGIN, NULL_SESSION, SESSION_IDLE_MS } from './fake-rpc.mjs'

const req = (id, sid, object, method, args = {}) => ({ jsonrpc: '2.0', id, method: 'call', params: [sid, object, method, args] })

async function signedIn(router) {
  const reply = await router.handle(req(1, NULL_SESSION, 'session', 'login', MOCK_LOGIN))
  return reply.result[1].ubus_rpc_session
}

describe('the mock router', () => {
  it('lets the null session sign in and nothing else, as rpcd\'s unauthenticated group does', async () => {
    const router = createFakeRouter({ answers })
    expect((await router.handle(req(1, NULL_SESSION, 'bm.agent', 'info'))).error).toEqual({ code: -32002, message: 'Access denied' })
    const wrong = await router.handle(req(2, NULL_SESSION, 'session', 'login', { username: 'root', password: 'nope' }))
    expect(wrong.result).toEqual([6])
    const sid = await signedIn(router)
    expect(sid).toMatch(/^[0-9a-f]{32}$/)
    expect((await router.handle(req(3, sid, 'bm.agent', 'info'))).result[0]).toBe(0)
  })

  it('grants a signed-in session exactly what the generated ACL grants', async () => {
    const router = createFakeRouter({ answers, acl: new Set(['bm.agent info']) })
    const sid = await signedIn(router)
    expect((await router.handle(req(2, sid, 'bm.agent', 'stats'))).error.code).toBe(-32002)
    expect((await router.handle(req(3, sid, 'bm.agent', 'info'))).result[0]).toBe(0)
  })

  it('answers a batch in order, keeping each request\'s id, and refuses an argument named ubus_rpc_session', async () => {
    const router = createFakeRouter({ answers })
    const sid = await signedIn(router)
    const out = await router.handle(JSON.stringify([req(7, sid, 'bm.agent', 'info'), req(8, sid, 'bm.agent', 'info', { ubus_rpc_session: sid })]))
    expect(out.map((one) => one.id)).toEqual([7, 8])
    expect(out[1].error.code).toBe(-32602)
  })

  it('forgets a session after five idle minutes, and in scenario expired after fifteen seconds whatever it does', async () => {
    let clock = 0
    const idle = createFakeRouter({ answers, now: () => clock })
    const sid = await signedIn(idle)
    clock += SESSION_IDLE_MS - 1
    expect((await idle.handle(req(2, sid, 'bm.agent', 'info'))).result[0]).toBe(0)
    clock += SESSION_IDLE_MS + 1
    expect((await idle.handle(req(3, sid, 'bm.agent', 'info'))).error.code).toBe(-32002)

    clock = 0
    const expired = createFakeRouter({ answers, scenario: 'expired', now: () => clock })
    const short = await signedIn(expired)
    clock += EXPIRED_AFTER_MS - 1
    expect((await expired.handle(req(2, short, 'bm.agent', 'info'))).result[0]).toBe(0)
    clock += 2
    expect((await expired.handle(req(3, short, 'bm.agent', 'info'))).error.code).toBe(-32002)
  })

  it('stops publishing the daemons in scenario stopped, but not rpcd\'s own objects', async () => {
    const router = createFakeRouter({ answers, scenario: 'stopped' })
    const sid = await signedIn(router)
    expect((await router.handle(req(2, sid, 'bm.agent', 'info'))).error).toEqual({ code: -32000, message: 'Object not found' })
  })

  it('holds every daemon call past the page\'s 20 s ceiling in scenario slow', async () => {
    const waited = []
    const router = createFakeRouter({ answers, scenario: 'slow', sleep: async (ms) => waited.push(ms) })
    const sid = await signedIn(router)
    await router.handle(req(2, sid, 'bm.agent', 'info'))
    expect(waited).toEqual([21_000])
  })

  it('refuses every change with a reason and findings, and still answers every read, in scenario refusals', async () => {
    const router = createFakeRouter({ answers, scenario: 'refusals', acl: new Set(['bm.agent info', 'bm.agent tune_set']) })
    const sid = await signedIn(router)
    expect((await router.handle(req(2, sid, 'bm.agent', 'info'))).result[0]).toBe(0)
    const write = await router.handle(req(3, sid, 'bm.agent', 'tune_set', {}))
    expect(write.result[1]).toMatchObject({ ok: false, reason: expect.any(String), findings: [{ level: 'error' }] })
  })

  it('answers a ui:true method it has no answer for as ubus status 3', async () => {
    const router = createFakeRouter({ answers: {}, acl: new Set(['bm.agent info']) })
    const sid = await signedIn(router)
    expect((await router.handle(req(2, sid, 'bm.agent', 'info'))).result).toEqual([3])
  })

  it('refuses an answer that breaks the contract, rather than hand the page a shape no daemon sends', async () => {
    const router = createFakeRouter({ answers: { 'bm.agent info': () => ({ release: 7 }) }, acl: new Set(['bm.agent info']) })
    const sid = await signedIn(router)
    await expect(router.handle(req(2, sid, 'bm.agent', 'info'))).rejects.toThrow('bm.agent info.release is typed "string"')
    expect(() => checkReplyAgainstContract('bm.agent', 'info', { notAKey: 1 })).toThrow('carries key "notAKey"')
  })

  it('every answer it ships today is one the contract accepts - idle, and with the guard armed', () => {
    const stores = () => {
      const armed = {}
      armGuard(armed)
      return [{}, armed]
    }
    for (const [key, answer] of Object.entries(answers)) {
      const [object, method] = key.split(' ')
      for (const scenario of ['default', '5000']) {
        for (const store of stores()) {
          expect(() => checkReplyAgainstContract(object, method, answer({}, { scenario, now: () => Date.now(), store }))).not.toThrow()
        }
      }
    }
  })

  it("keeps each router's state to itself: arming one router's guard arms nobody else's", async () => {
    const one = createFakeRouter({ answers })
    const two = createFakeRouter({ answers })
    armGuard(one.store)
    expect(answers['bm.agent guard_status']({}, { scenario: 'default', now: () => Date.now(), store: one.store }).armed).toBe(true)
    expect(answers['bm.agent guard_status']({}, { scenario: 'default', now: () => Date.now(), store: two.store }).armed).toBe(false)
    expect(answers['bm.agent guard_confirm']({}, { scenario: 'default', now: () => Date.now(), store: one.store }).ok).toBe(true)
    expect(answers['bm.agent guard_status']({}, { scenario: 'default', now: () => Date.now(), store: one.store }).armed).toBe(false)
  })
})
