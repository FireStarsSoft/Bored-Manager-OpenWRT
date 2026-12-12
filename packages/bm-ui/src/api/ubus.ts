/**
 * The one door to the router: JSON-RPC 2.0 over `POST /ubus`, the format
 * uhttpd-mod-ubus answers at its prefix (`uhttpd.main.ubus_prefix`, `/ubus` by
 * default) and the one LuCI itself speaks.
 *
 * What uhttpd does with it (`ubus.c` at the pinned uhttpd commit, read for
 * this file): a call is `{"method": "call", "params": [sid, object, method,
 * args]}`; uhttpd asks rpcd whether `sid` may call `object.method` and answers
 * `-32002 Access denied` if not, `-32000 Object not found` when nothing is
 * published under that name, and otherwise `"result": [status, data?]` - the
 * ubus status first, the reply second, present only when there is one. It
 * injects `ubus_rpc_session` into the args itself and refuses a request that
 * carries its own (`-32602`). An array of requests is a batch, answered as an
 * array in the same order; a body over 64 KB is refused whole, which is why a
 * batch that would be larger is split here. uhttpd's own ceiling on a ubus call
 * is `script_timeout` (60 s by default); this page gives up after 20 s, the
 * ceiling a person watches a spinner for - long jobs are polled, never waited
 * on (design §6b, F03).
 *
 * Calls made in the same turn of the event loop leave together, as one batch:
 * a page that asks three questions at once costs one request.
 */

export const NULL_SESSION = '00000000000000000000000000000000'

/** How long one request may take before this page stops waiting for it. */
export const TRANSPORT_TIMEOUT_MS = 20_000

/** uhttpd's `UH_UBUS_MAX_POST_SIZE`: a longer body is refused as a parse error. */
export const MAX_POST_BYTES = 65_536

/** Where the router publishes ubus over HTTP, relative to the page's origin. */
export const UBUS_PATH = '/ubus'

let endpoint = UBUS_PATH
/** LuCI may proxy ubus at a different same-origin path. Never accept a token in a URL. */
export function setEndpoint(path: string): void {
  const url = new URL(path, window.location.origin)
  if (url.origin !== window.location.origin || url.search || url.hash || url.username || url.password) throw new Error('Invalid router RPC address')
  endpoint = url.pathname
}

export type UbusErrorKind =
  /** ubus answered with a non-zero status (`result[0]`): `code` is that status. */
  | 'status'
  /** uhttpd answered with a JSON-RPC error: `code` is -32000 ... -32700. */
  | 'rpc'
  /** Nothing came back within `TRANSPORT_TIMEOUT_MS`. */
  | 'timeout'
  /** The server answered an HTTP error: `code` is the HTTP status. */
  | 'http'
  /** The request never arrived: no route, connection refused, page offline. */
  | 'network'
  /** An answer came back that is not the JSON-RPC shape above. */
  | 'malformed'
  /** The request alone is larger than uhttpd accepts; it was never sent. */
  | 'too-large'

export class UbusError extends Error {
  readonly kind: UbusErrorKind
  readonly code: number | null
  readonly object: string
  readonly method: string

  constructor(kind: UbusErrorKind, code: number | null, object: string, method: string, message: string) {
    super(message)
    this.name = 'UbusError'
    this.kind = kind
    this.code = code
    this.object = object
    this.method = method
  }
}

/** The one JSON-RPC error that means "sign in again" (or "this login may not"). */
export const ACCESS_DENIED = -32002

type Pending = {
  id: number
  object: string
  method: string
  body: string
  bytes: number
  resolve: (value: unknown) => void
  reject: (error: UbusError) => void
}

let sessionOf: () => string = () => NULL_SESSION
let queue: Pending[] = []
let scheduled = false
let nextId = 1
const encoder = new TextEncoder()
const deniedListeners = new Set<(error: UbusError) => void>()

/** Where a call finds its session id when it names none (`./session` sets it). */
export function setSessionSource(source: () => string): void {
  sessionOf = source
}

/** Told about every `-32002` - `./session` opens the sign-in dialog from it. */
export function onAccessDenied(listener: (error: UbusError) => void): () => void {
  deniedListeners.add(listener)
  return () => {
    deniedListeners.delete(listener)
  }
}

/**
 * Calls `object.method` with `args` and resolves to its reply, or rejects with
 * a `UbusError`. `sid` overrides the session for this one call - the sign-in
 * itself goes out on the null session whatever this page holds.
 */
export function call<R>(object: string, method: string, args: object = {}, sid?: string): Promise<R> {
  return new Promise<R>((resolve, reject) => {
    const id = nextId++
    const body = JSON.stringify({
      jsonrpc: '2.0',
      id,
      method: 'call',
      params: [sid ?? sessionOf(), object, method, args]
    })
    const bytes = encoder.encode(body).byteLength
    queue.push({ id, object, method, body, bytes, resolve: resolve as (value: unknown) => void, reject })
    if (!scheduled) {
      scheduled = true
      queueMicrotask(flush)
    }
  })
}

function flush(): void {
  scheduled = false
  const pending = queue
  queue = []
  let batch: Pending[] = []
  let size = 2
  for (const one of pending) {
    if (one.bytes + 2 > MAX_POST_BYTES) {
      one.reject(new UbusError('too-large', null, one.object, one.method, `request of ${one.bytes} bytes`))
      continue
    }
    if (batch.length && size + one.bytes + 1 > MAX_POST_BYTES) {
      void send(batch)
      batch = []
      size = 2
    }
    batch.push(one)
    size += one.bytes + 1
  }
  if (batch.length) void send(batch)
}

async function send(batch: Pending[]): Promise<void> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), TRANSPORT_TIMEOUT_MS)
  const failAll = (kind: UbusErrorKind, code: number | null, message: string) => {
    for (const one of batch) one.reject(new UbusError(kind, code, one.object, one.method, message))
  }

  let text: string
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: `[${batch.map((one) => one.body).join(',')}]`,
      cache: 'no-store',
      signal: controller.signal
    })
    if (!response.ok) {
      failAll('http', response.status, `HTTP ${response.status}`)
      return
    }
    text = await response.text()
  } catch (error) {
    if (controller.signal.aborted) failAll('timeout', null, `no answer within ${TRANSPORT_TIMEOUT_MS / 1000} s`)
    else failAll('network', null, String((error as Error)?.message ?? error))
    return
  } finally {
    clearTimeout(timer)
  }

  let replies: unknown
  try {
    replies = JSON.parse(text)
  } catch {
    failAll('malformed', null, 'not JSON')
    return
  }
  // A whole-request refusal (a body uhttpd could not parse) comes back as one
  // object, not as the array a batch asked for.
  const list = Array.isArray(replies) ? replies : [replies]
  const byId = new Map<unknown, unknown>()
  for (const reply of list) {
    if (reply && typeof reply === 'object' && 'id' in reply) byId.set((reply as { id: unknown }).id, reply)
  }
  for (const one of batch) settle(one, byId.get(one.id) ?? (list.length === 1 && !Array.isArray(replies) ? replies : undefined))
}

function settle(one: Pending, reply: unknown): void {
  if (!reply || typeof reply !== 'object') {
    one.reject(new UbusError('malformed', null, one.object, one.method, 'no answer for this call'))
    return
  }
  const { error, result } = reply as { error?: { code?: unknown; message?: unknown }; result?: unknown }
  if (error && typeof error === 'object') {
    const code = typeof error.code === 'number' ? error.code : null
    const failure = new UbusError('rpc', code, one.object, one.method, String(error.message ?? 'JSON-RPC error'))
    if (code === ACCESS_DENIED) for (const listener of deniedListeners) listener(failure)
    one.reject(failure)
    return
  }
  if (!Array.isArray(result) || typeof result[0] !== 'number') {
    one.reject(new UbusError('malformed', null, one.object, one.method, 'no result'))
    return
  }
  if (result[0] !== 0) {
    one.reject(new UbusError('status', result[0], one.object, one.method, `ubus status ${result[0]}`))
    return
  }
  one.resolve(result.length > 1 && result[1] && typeof result[1] === 'object' ? result[1] : {})
}
