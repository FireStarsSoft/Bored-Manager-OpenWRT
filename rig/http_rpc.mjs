import crypto from 'node:crypto'

// A bounded body read independent of browser response events. Callers select
// the lab endpoint and permitted methods; credentials never enter diagnostics.
export async function readJsonHttp(url, payload, { timeoutMs = 15000, maxBytes = 2 * 1024 * 1024 } = {}) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  const started = performance.now(), chunks = []
  const facts = { complete: false, bytes: 0 }
  try {
    const response = await fetch(url, { method: 'POST', redirect: 'error', signal: controller.signal,
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
    facts.status = response.status
    facts.headers = Object.fromEntries(['content-type', 'content-length', 'transfer-encoding']
      .map(name => [name, response.headers.get(name)]))
    if (response.status !== 200) throw Error('HTTP status ' + response.status)
    const reader = response.body.getReader()
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      facts.bytes += value.length
      if (facts.bytes > maxBytes) {
        controller.abort()
        throw Error('HTTP body exceeds evidence size bound')
      }
      chunks.push(value)
    }
    const body = Buffer.concat(chunks)
    facts.sha256 = crypto.createHash('sha256').update(body).digest('hex')
    const value = JSON.parse(body.toString('utf8'))
    facts.complete = true
    return { facts, value }
  } catch (error) {
    facts.error = controller.signal.aborted ? 'HTTP body timed out or exceeded its size bound' : String(error.message)
    const wrapped = Error(facts.error)
    wrapped.facts = facts
    throw wrapped
  } finally {
    clearTimeout(timer)
    facts.elapsedMs = performance.now() - started
  }
}

export function rpcValues(value, ids) {
  const replies = Array.isArray(value) ? value : [value]
  if (replies.length !== ids.length || new Set(replies.map(x => x?.id)).size !== ids.length)
    throw Error('RPC response is missing or duplicates an id')
  return ids.map(id => {
    const row = replies.find(x => x?.id === id)
    if (row?.jsonrpc !== '2.0' || row.error || !Array.isArray(row.result) || row.result[0] !== 0)
      throw Error('RPC id ' + id + ' failed or returned a different envelope')
    return row.result[1]
  })
}

export async function loginLuciSession(base, password) {
  const started = performance.now()
  const response = await fetch(base + '/cgi-bin/luci/admin/services/bm', {
    method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(15000),
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ luci_username: 'root', luci_password: password }),
  })
  const cookie = response.headers.get('set-cookie') ?? ''
  const sid = /(?:^|,\s*)sysauth_http=([a-f0-9]{32})(?:;|$)/.exec(cookie)?.[1]
  await response.arrayBuffer()
  if (response.status !== 302 || !sid || sid === '0'.repeat(32)) throw Error('LuCI did not establish an authenticated session')
  return { sid, facts: { status: response.status, authenticatedCookie: true, elapsedMs: performance.now() - started } }
}

export async function destroyLuciSession(base, sid) {
  if (!/^[a-f0-9]{32}$/.test(sid) || sid === '0'.repeat(32)) throw Error('Not an owned authenticated session')
  // LuCI's admin/index action_logout destroys its own authenticated session;
  // RPC ACLs do not grant session.destroy to the web session itself.
  const response = await fetch(base + '/cgi-bin/luci/admin/logout', { redirect: 'manual',
    headers: { Cookie: 'sysauth_http=' + sid }, signal: AbortSignal.timeout(15000) })
  const cleared = /(?:^|,\s*)sysauth_http=;/.test(response.headers.get('set-cookie') ?? '')
  await response.arrayBuffer()
  if (response.status !== 302 || !cleared) throw Error('LuCI did not acknowledge clearing the owned session')
  const check = await readJsonHttp(base + '/ubus/', {
    jsonrpc: '2.0', id: 99, method: 'call', params: [sid, 'system', 'board', {}],
  })
  if (check.value?.id !== 99 || check.value?.error?.code !== -32002)
    throw Error('Owned session was not denied after logout')
  return { status: response.status, cookieCleared: cleared, deniedAfterLogout: true, verification: check.facts }
}
