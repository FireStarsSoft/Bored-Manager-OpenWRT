// @vitest-environment node
import { createServer } from 'node:http'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { middleware } from './mock-router.mjs'

let server, origin
beforeAll(async () => {
  const handler = middleware()
  server = createServer((req, res) => handler(req, res, () => { res.statusCode = 404; res.end() }))
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${server.address().port}`
})
afterAll(async () => { await new Promise(resolve => server.close(resolve)) })
async function rpc(sid, object, method, args = {}) {
  const res = await fetch(origin + '/ubus', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'call', params: [sid, object, method, args] }) })
  expect(res.headers.get('content-type')).toBe('application/json')
  return res.json()
}
describe('HTTP transport through the local router fixture', () => {
  it('serves the actual LuCI view without leaking session credentials in the page', async () => {
    const page = await fetch(origin + '/cgi-bin/luci/admin/services/bm').then(r => r.text())
    expect(page).toContain('/ci/luci-fixture.js')
    expect(page).not.toContain('ubus_rpc_session')
    const script = await fetch(origin + '/ci/luci-fixture.js').then(r => r.text())
    expect(script).toContain("event.source !== frame.contentWindow")
    expect(script).toContain("'src': '/bm/'")
  })
  it('requires a live session, preserves daemon replies, rejects ACL violations and expires a destroyed session', async () => {
    const nullSid = '0'.repeat(32)
    expect((await rpc(nullSid, 'bm.agent', 'info')).error.code).toBe(-32002)
    const login = await rpc(nullSid, 'session', 'login', { username: 'root', password: 'mock' })
    const sid = login.result[1].ubus_rpc_session
    expect((await rpc(sid, 'bm.agent', 'info')).result[1].methods).toContain('dashboard')
    expect((await rpc(sid, 'bm.agent', 'config_show')).error.code).toBe(-32002)
    expect((await rpc(sid, 'session', 'access', { scope: 'ubus', object: 'session', function: 'access' })).result[1].access).toBe(true)
    await rpc(sid, 'session', 'destroy')
    expect((await rpc(sid, 'bm.agent', 'info')).error.code).toBe(-32002)
  })
})
