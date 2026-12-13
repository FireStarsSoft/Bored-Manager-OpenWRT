// fake-rpc.mjs - the router the router UI talks to when there is no router:
// uhttpd's `/ubus` JSON-RPC door, rpcd's sessions and ACL, and the three
// daemons' answers, in one object a test drives directly and
// `mock-router.mjs` serves over HTTP to `npm run ui:dev`.
//
// Faithful where the page depends on it, and nowhere else. The wire rules are
// uhttpd's (`ubus.c` at the pinned commit): a call is `{method:"call",
// params:[sid, object, method, args]}`; a session that may not make it is
// `-32002 Access denied`; nothing published under that object name is
// `-32000 Object not found`; an argument named `ubus_rpc_session` is
// `-32602`; otherwise `result: [status, data?]`. The session rules are rpcd's:
// the null session may only call `session.access`/`session.login`
// (`unauthenticated.json`), a wrong password is ubus status 6, a session ends
// after 300 s without a call, and a signed-in session may call exactly what
// the generated ACL `packages/bm-ui/files/usr/share/rpcd/acl.d/bm-ui.json`
// grants - stricter than root's `*` on a real router on purpose, so a page
// that reaches past the ACL fails here, in development, the way it would for
// any login but root.
//
// What no router does: every answer a fixture hands back is checked against
// `packages/contract/<object>.json`'s `reply` map for that method (records,
// enums and all - `checkReplyAgainstContract`, lifted from the retired LuCI
// harness), so a mock answer cannot drift from what the daemon actually sends.

import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const ROOT = join(HERE, '..', '..', '..')
const CONTRACT_DIR = join(ROOT, 'packages', 'contract')
const ACL_PATH = join(ROOT, 'packages', 'bm-ui', 'files', 'usr', 'share', 'rpcd', 'acl.d', 'bm-ui.json')

export const NULL_SESSION = '00000000000000000000000000000000'
export const SESSION_IDLE_MS = 300_000
export const MOCK_LOGIN = { username: 'root', password: 'mock' }
export const SCENARIOS = ['default', 'stopped', '5000', 'refusals', 'slow', 'expired']

/** How long `slow` holds every daemon call: past the page's 20 s transport ceiling. */
export const SLOW_MS = 21_000
/** How long a session lasts in `expired`: past the page's 10 s fresh-session rule. */
export const EXPIRED_AFTER_MS = 15_000

const DAEMONS = new Set(['bm.agent', 'bm.wanbind', 'bm.pppoe'])

// --------------------------------------------------------------------------
// the contract, and a reply checked against it
// --------------------------------------------------------------------------

const contractCache = new Map()

export function loadContract(object) {
  if (contractCache.has(object)) return contractCache.get(object)
  const path = join(CONTRACT_DIR, `${object}.json`)
  const data = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : null
  contractCache.set(object, data)
  return data
}

let enumsCache = null

function loadEnums() {
  if (!enumsCache) {
    const path = join(CONTRACT_DIR, 'enums.json')
    enumsCache = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')).enums : {}
  }
  return enumsCache
}

function typeError(path, typeName, value) {
  throw new TypeError(`fake-rpc: ${path} is typed "${typeName}" in the contract but the fixture reply carries ${JSON.stringify(value)}`)
}

/**
 * Recursively checks `value` against one contract type string - the
 * vocabulary `packages/contract/README.md` "The type vocabulary" defines: the
 * five primitives, `double`, a trailing `?` (nullable), a trailing `[]`
 * (array), a lowercase name (an `enums.json` member), an Uppercase name (a
 * record in `records`, or the untyped stub - any non-null object - when the
 * object's own `records` block does not define it) and `name|''`.
 */
export function checkType(typeName, value, records, enums, path) {
  if (typeName.endsWith("|''")) {
    if (value === '') return
    checkType(typeName.slice(0, -3), value, records, enums, path)
    return
  }
  if (typeName.endsWith('?')) {
    if (value === null) return
    checkType(typeName.slice(0, -1), value, records, enums, path)
    return
  }
  if (typeName.endsWith('[]')) {
    if (!Array.isArray(value)) return typeError(path, typeName, value)
    const base = typeName.slice(0, -2)
    value.forEach((item, i) => checkType(base, item, records, enums, `${path}[${i}]`))
    return
  }

  switch (typeName) {
    case 'string':
      if (typeof value !== 'string') typeError(path, typeName, value)
      return
    case 'int':
      if (!Number.isInteger(value)) typeError(path, typeName, value)
      return
    case 'bool':
      if (typeof value !== 'boolean') typeError(path, typeName, value)
      return
    case 'double':
      if (typeof value !== 'number' || !Number.isFinite(value)) typeError(path, typeName, value)
      return
    case 'array':
      if (!Array.isArray(value)) typeError(path, typeName, value)
      return
    case 'object':
      if (typeof value !== 'object' || value === null || Array.isArray(value)) typeError(path, typeName, value)
      return
    default:
      break
  }

  if (/^[a-z]/.test(typeName)) {
    const en = enums[typeName]
    if (!en) throw new TypeError(`fake-rpc: ${path} names enum "${typeName}", which packages/contract/enums.json does not define`)
    if (!en.members.includes(value)) typeError(path, typeName, value)
    return
  }

  const record = records[typeName]
  if (!record) {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) typeError(path, typeName, value)
    return
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return typeError(path, typeName, value)
  const optional = new Set(record.optional || [])
  for (const field of Object.keys(record.fields)) {
    if (!(field in value)) {
      if (optional.has(field)) continue
      typeError(`${path}.${field}`, record.fields[field], undefined)
      continue
    }
    checkType(record.fields[field], value[field], records, enums, `${path}.${field}`)
  }
}

/** Throws unless every key of `reply` is in the method's contract `reply` map, typed as it says. */
export function checkReplyAgainstContract(object, method, reply) {
  const contract = loadContract(object)
  if (!contract) throw new TypeError(`fake-rpc: packages/contract/${object}.json does not exist`)
  const methodDef = contract.methods?.[method]
  if (!methodDef) throw new TypeError(`fake-rpc: "${object} ${method}" is not a method packages/contract/${object}.json declares`)
  if (typeof reply !== 'object' || reply === null || Array.isArray(reply)) {
    throw new TypeError(`fake-rpc: ${object} ${method}'s fixture reply must be an object, got ${JSON.stringify(reply)}`)
  }
  const enums = loadEnums()
  const records = contract.records || {}
  for (const key of Object.keys(reply)) {
    const typeName = methodDef.reply[key]
    if (typeName === undefined) {
      throw new TypeError(
        `fake-rpc: ${object} ${method}'s fixture reply carries key "${key}", which packages/contract/${object}.json's reply map for this method does not list`
      )
    }
    checkType(typeName, reply[key], records, enums, `${object} ${method}.${key}`)
  }
}

// --------------------------------------------------------------------------
// the ACL the router UI ships
// --------------------------------------------------------------------------

function loadAcl() {
  const granted = new Set()
  if (!existsSync(ACL_PATH)) return granted
  const doc = JSON.parse(readFileSync(ACL_PATH, 'utf8'))
  for (const group of Object.values(doc)) {
    for (const side of ['read', 'write']) {
      for (const [object, methods] of Object.entries(group?.[side]?.ubus ?? {})) {
        for (const method of methods) granted.add(`${object} ${method}`)
      }
    }
  }
  return granted
}

// --------------------------------------------------------------------------
// the router
// --------------------------------------------------------------------------

/**
 * One fake router. `answers` maps `"object method"` to a function
 * `(args, context) => reply` - `context` carries the scenario, the clock and
 * `store`, this router's own mutable state (the guard a write armed, a job an
 * install started), so two routers in two tests never share one - and every
 * reply is checked against the contract before it leaves. `now` and
 * `sleep` are injectable so a test runs the `slow` and `expired` scenarios
 * without waiting for them.
 */
export function createFakeRouter({ answers = {}, scenario = 'default', now = () => Date.now(), sleep = (ms) => new Promise((r) => setTimeout(r, ms)), acl = loadAcl() } = {}) {
  if (!SCENARIOS.includes(scenario)) throw new Error(`fake-rpc: unknown scenario "${scenario}" (${SCENARIOS.join(', ')})`)
  const sessions = new Map()
  const calls = []
  const state = { scenario }
  const store = {}

  function login(args) {
    if (typeof args.username !== 'string' || typeof args.password !== 'string') return { status: 2 }
    if (args.username !== MOCK_LOGIN.username || args.password !== MOCK_LOGIN.password) return { status: 6 }
    const sid = randomBytes(16).toString('hex')
    const at = now()
    sessions.set(sid, { username: args.username, createdAt: at, lastUsed: at })
    const timeout = SESSION_IDLE_MS / 1000
    return {
      status: 0,
      data: { ubus_rpc_session: sid, timeout, expires: timeout, acls: {}, data: { username: args.username } }
    }
  }

  /** The live session for `sid`, touched - or null when there is none, or it lapsed. */
  function session(sid) {
    const found = sessions.get(sid)
    if (!found) return null
    const at = now()
    const lapsed =
      at - found.lastUsed > SESSION_IDLE_MS || (state.scenario === 'expired' && at - found.createdAt > EXPIRED_AFTER_MS)
    if (lapsed) {
      sessions.delete(sid)
      return null
    }
    found.lastUsed = at
    return found
  }

  function allowed(sid, object, method) {
    if (sid === NULL_SESSION) return object === 'session' && (method === 'access' || method === 'login')
    if (!session(sid)) return false
    if (object === 'session') return method === 'destroy' || method === 'access'
    return acl.has(`${object} ${method}`)
  }

  function published(object) {
    if (object === 'session' || object === 'bm.status') return true
    if (!DAEMONS.has(object)) return false
    return state.scenario !== 'stopped'
  }

  /** One JSON-RPC request object in, one response object out. */
  async function handleOne(request) {
    const id = request && typeof request === 'object' && 'id' in request ? request.id : null
    const reply = (body) => ({ jsonrpc: '2.0', id, ...body })
    const rpcError = (code, message) => reply({ error: { code, message } })
    if (!request || typeof request !== 'object' || request.method !== 'call' || !Array.isArray(request.params)) {
      return rpcError(request?.method && request.method !== 'call' ? -32601 : -32700, request?.method && request.method !== 'call' ? 'Method not found' : 'Parse error')
    }
    const [sid, object, method, args] = request.params
    if (typeof sid !== 'string' || typeof object !== 'string' || typeof method !== 'string' || !args || typeof args !== 'object') {
      return rpcError(-32700, 'Parse error')
    }
    if (!published(object)) return rpcError(-32000, 'Object not found')
    if (!allowed(sid, object, method)) return rpcError(-32002, 'Access denied')
    if ('ubus_rpc_session' in args) return rpcError(-32602, 'Invalid parameters')

    calls.push({ object, method, args })

    if (object === 'session') {
      if (method === 'login') {
        const answer = login(args)
        return reply({ result: answer.data ? [answer.status, answer.data] : [answer.status] })
      }
      if (method === 'destroy') {
        sessions.delete(sid)
        return reply({ result: [0] })
      }
      return reply({ result: [0, { access: true }] })
    }

    if (state.scenario === 'slow') await sleep(SLOW_MS)

    const contract = loadContract(object)
    const methodDef = contract?.methods?.[method]
    if (!methodDef) return reply({ result: [3] })

    // `refusals` (T77): every change is refused with a reason and findings,
    // and every read still answers - the pages have to draw their controls
    // before a refusal can be said beside one. (T75 failed the reads too,
    // which left a page nothing to refuse.)
    if (state.scenario === 'refusals') {
      if (methodDef.access === 'write') {
        return reply({
          result: [
            0,
            {
              ok: false,
              reason: 'The mock router refuses every change in the refusals scenario.',
              findings: [{ level: 'error', label: 'refused on purpose', detail: 'Scenario refusals: nothing is written.' }]
            }
          ]
        })
      }
    }

    const answer = answers[`${object} ${method}`]
    if (!answer) return reply({ result: [3] })
    const data = answer(args, { scenario: state.scenario, now, store })
    checkReplyAgainstContract(object, method, data)
    return reply({ result: [0, data] })
  }

  /** A request body as uhttpd reads it: one object, or a batch array. */
  async function handle(body) {
    let parsed
    try {
      parsed = typeof body === 'string' ? JSON.parse(body) : body
    } catch {
      return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }
    }
    if (Array.isArray(parsed)) {
      const out = []
      for (const one of parsed) out.push(await handleOne(one))
      return out
    }
    return handleOne(parsed)
  }

  return {
    handle,
    calls,
    sessions,
    store,
    setScenario(name) {
      if (!SCENARIOS.includes(name)) throw new Error(`fake-rpc: unknown scenario "${name}"`)
      state.scenario = name
    },
    get scenario() {
      return state.scenario
    }
  }
}
