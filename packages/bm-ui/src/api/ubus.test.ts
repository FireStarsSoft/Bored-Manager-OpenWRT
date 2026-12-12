import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { call, MAX_POST_BYTES, NULL_SESSION, onAccessDenied, setSessionSource, TRANSPORT_TIMEOUT_MS, UbusError } from './ubus'

type Sent = { jsonrpc: string; id: number; method: string; params: [string, string, string, Record<string, unknown>] }

/** A `fetch` that answers each request of a batch with `reply(request)`. */
function stubFetch(reply: (request: Sent) => unknown) {
  const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
    const batch = JSON.parse(String(init.body)) as Sent[]
    return new Response(JSON.stringify(batch.map((one) => ({ jsonrpc: '2.0', id: one.id, ...(reply(one) as object) }))), { status: 200 })
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

const bodies = (fetchMock: ReturnType<typeof stubFetch>) => fetchMock.mock.calls.map(([, init]) => JSON.parse(String(init.body)) as Sent[])

describe('call()', () => {
  beforeEach(() => setSessionSource(() => 'a'.repeat(32)))
  afterEach(() => setSessionSource(() => NULL_SESSION))

  it('sends calls made in one turn as one batch, the session first in params, and resolves each to its reply', async () => {
    const fetchMock = stubFetch((one) => ({ result: [0, { answer: one.params[2] }] }))
    const [a, b] = await Promise.all([call('bm.agent', 'info', {}), call('bm.agent', 'stats', { x: 1 })])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [batch] = bodies(fetchMock)
    expect(batch.map((one) => one.params)).toEqual([
      ['a'.repeat(32), 'bm.agent', 'info', {}],
      ['a'.repeat(32), 'bm.agent', 'stats', { x: 1 }]
    ])
    expect(fetchMock.mock.calls[0][0]).toBe('/ubus')
    expect(a).toEqual({ answer: 'info' })
    expect(b).toEqual({ answer: 'stats' })
  })

  it('sends the sign-in on the session it is given, whatever the page holds', async () => {
    const fetchMock = stubFetch(() => ({ result: [0, {}] }))
    await call('session', 'login', { username: 'root', password: 'x' }, NULL_SESSION)
    expect(bodies(fetchMock)[0][0].params[0]).toBe(NULL_SESSION)
  })

  it('resolves a reply with no data to an empty object', async () => {
    stubFetch(() => ({ result: [0] }))
    await expect(call('bm.agent', 'info')).resolves.toEqual({})
  })

  it('rejects a non-zero ubus status with its number', async () => {
    stubFetch(() => ({ result: [4] }))
    await expect(call('bm.agent', 'info')).rejects.toMatchObject({ kind: 'status', code: 4, object: 'bm.agent', method: 'info' })
  })

  it('rejects a JSON-RPC error with its code, and tells the access-denied listeners about -32002', async () => {
    stubFetch(() => ({ error: { code: -32002, message: 'Access denied' } }))
    const heard: UbusError[] = []
    const stop = onAccessDenied((error) => heard.push(error))
    await expect(call('bm.agent', 'info')).rejects.toMatchObject({ kind: 'rpc', code: -32002 })
    stop()
    expect(heard).toHaveLength(1)
    expect(heard[0].method).toBe('info')
  })

  it('does not tell the listeners about any other JSON-RPC error', async () => {
    stubFetch(() => ({ error: { code: -32000, message: 'Object not found' } }))
    const heard: UbusError[] = []
    const stop = onAccessDenied((error) => heard.push(error))
    await expect(call('bm.wanbind', 'info')).rejects.toMatchObject({ kind: 'rpc', code: -32000 })
    stop()
    expect(heard).toHaveLength(0)
  })

  it('rejects every call of the batch with the HTTP status when the server answers an error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('Not Found', { status: 404 })))
    const results = await Promise.allSettled([call('bm.agent', 'info'), call('bm.agent', 'stats')])
    expect(results.map((r) => (r.status === 'rejected' ? (r.reason as UbusError).kind : 'ok'))).toEqual(['http', 'http'])
    expect(((results[0] as PromiseRejectedResult).reason as UbusError).code).toBe(404)
  })

  it('rejects as network when the request never arrives', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => Promise.reject(new TypeError('Failed to fetch'))))
    await expect(call('bm.agent', 'info')).rejects.toMatchObject({ kind: 'network' })
  })

  it('rejects as malformed when the answer is not JSON-RPC', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('<html>', { status: 200 })))
    await expect(call('bm.agent', 'info')).rejects.toMatchObject({ kind: 'malformed' })
  })

  it('rejects every call with the whole-request refusal uhttpd sends for a body it cannot parse', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }), { status: 200 })))
    const results = await Promise.allSettled([call('bm.agent', 'info'), call('bm.agent', 'stats')])
    expect(results.map((r) => (r.status === 'rejected' ? (r.reason as UbusError).code : null))).toEqual([-32700, -32700])
  })

  it('gives up after the transport ceiling and says so as a timeout', async () => {
    vi.useFakeTimers()
    try {
      vi.stubGlobal(
        'fetch',
        vi.fn(
          (_url: string, init: RequestInit) =>
            new Promise((_resolve, reject) => init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError'))))
        )
      )
      const pending = call('bm.agent', 'info')
      const settled = expect(pending).rejects.toMatchObject({ kind: 'timeout' })
      await vi.advanceTimersByTimeAsync(TRANSPORT_TIMEOUT_MS - 1)
      let early = false
      void pending.catch(() => (early = true))
      await Promise.resolve()
      expect(early).toBe(false)
      await vi.advanceTimersByTimeAsync(1)
      await settled
    } finally {
      vi.useRealTimers()
    }
  })

  it('splits a batch that would pass uhttpd\'s 64 KB body limit, and refuses a single call larger than it without sending it', async () => {
    const fetchMock = stubFetch(() => ({ result: [0, {}] }))
    const big = 'x'.repeat(40_000)
    const results = await Promise.allSettled([
      call('bm.agent', 'a', { big }),
      call('bm.agent', 'b', { big }),
      call('bm.agent', 'c', { huge: 'y'.repeat(MAX_POST_BYTES) })
    ])
    expect(results.map((r) => r.status)).toEqual(['fulfilled', 'fulfilled', 'rejected'])
    expect(((results[2] as PromiseRejectedResult).reason as UbusError).kind).toBe('too-large')
    expect(fetchMock).toHaveBeenCalledTimes(2)
    for (const [, init] of fetchMock.mock.calls) expect(new TextEncoder().encode(String(init.body)).byteLength).toBeLessThanOrEqual(MAX_POST_BYTES)
  })
})
