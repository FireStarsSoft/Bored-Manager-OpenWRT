import { test } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { readJsonHttp, rpcValues, loginLuciSession, destroyLuciSession } from './http_rpc.mjs'

test('direct HTTP distinguishes complete chunked JSON, malformed, excessive and stalled bodies', async () => {
  const server = http.createServer((request, response) => {
    request.resume()
    response.writeHead(200, { 'Content-Type': 'application/json', 'Transfer-Encoding': 'chunked' })
    if (request.url === '/complete') { response.write('{"ok":'); response.end('true}') }
    else if (request.url === '/invalid') response.end('{"unfinished"')
    else if (request.url === '/large') response.end('"'+ 'x'.repeat(200) + '"')
    else response.write('{"pending":')
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const base = 'http://127.0.0.1:' + server.address().port
  try {
    const good = await readJsonHttp(base + '/complete', {})
    assert.deepEqual(good.value, { ok: true }); assert.equal(good.facts.complete, true)
    for (const [route, options] of [['invalid', {}], ['large', { maxBytes: 100 }], ['stalled', { timeoutMs: 40 }]]) {
      await assert.rejects(readJsonHttp(base + '/' + route, {}, options), error =>
        error.facts.complete === false && error.facts.bytes > 0 && Number.isFinite(error.facts.elapsedMs))
    }
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
})

test('RPC batch validation requires every unique id and successful envelope', () => {
  const good = id => ({ jsonrpc: '2.0', id, result: [0, { id }] })
  assert.deepEqual(rpcValues([good(2), good(1)], [1, 2]), [{ id: 1 }, { id: 2 }])
  for (const bad of [[good(1)], [good(1), good(1)], [good(3), good(4)],
                    [good(1), { ...good(2), result: [4] }], [good(1), { ...good(2), error: {} }]])
    assert.throws(() => rpcValues(bad, [1, 2]))
})

test('logout requires the cookie to clear and the same session to be denied', async () => {
  let deny = true
  const sid = 'b'.repeat(32)
  const server = http.createServer((request, response) => {
    request.resume()
    if (request.url.endsWith('/logout')) {
      assert.equal(request.headers.cookie, 'sysauth_http=' + sid)
      response.writeHead(302, { 'Set-Cookie': 'sysauth_http=; expires=Thu, 01 Jan 1970 01:00:00 GMT; path=/cgi-bin/luci/' })
      response.end()
    } else {
      response.setHeader('Content-Type', 'application/json')
      response.end(JSON.stringify(deny ? { id: 99, error: { code: -32002 } } : { id: 99, result: [0, {}] }))
    }
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const base = 'http://127.0.0.1:' + server.address().port
  try {
    assert.equal((await destroyLuciSession(base, sid)).deniedAfterLogout, true)
    deny = false
    await assert.rejects(destroyLuciSession(base, sid), /not denied/)
    await assert.rejects(destroyLuciSession(base, '0'.repeat(32)), /Not an owned/)
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
})

test('LuCI login requires the authenticated cookie and does not return it as diagnostics', async () => {
  let cookie = 'a'.repeat(32)
  const server = http.createServer((request, response) => {
    let body = ''
    request.on('data', chunk => { body += chunk })
    request.on('end', () => {
      assert.equal(new URLSearchParams(body).get('luci_password'), 'test value &')
      response.writeHead(302, { 'Set-Cookie': 'sysauth_http=' + cookie + '; path=/cgi-bin/luci/' })
      response.end()
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const base = 'http://127.0.0.1:' + server.address().port
  try {
    const result = await loginLuciSession(base, 'test value &')
    assert.equal(result.sid, cookie); assert.equal(JSON.stringify(result.facts).includes(cookie), false)
    cookie = '0'.repeat(32)
    await assert.rejects(loginLuciSession(base, 'test value &'), /did not establish/)
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
})
