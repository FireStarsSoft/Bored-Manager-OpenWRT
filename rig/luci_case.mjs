import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { parseArgs } from 'node:util'

export const SERVICES = '/cgi-bin/luci/admin/services/bm'

export function findReply(replies, object, method, query, since = 0) {
  return replies.slice(since).find(x => x.object === object && x.method === method && x.status === 0
    && Object.entries(query).every(([key, value]) => x.args?.[key] === value))
}

// Trace only envelope IDs from an unfinished body; never persist response
// values or authentication fields from Chromium's byte stream.
export function streamedRpcIds(prefix) {
  return [...prefix.matchAll(/"jsonrpc"\s*:\s*"2\.0"\s*,\s*"id"\s*:\s*("(?:\\.|[^"\\])*"|[0-9]+)/g)]
    .map(match => JSON.parse(match[1]))
}

export async function withDeadline(promise, milliseconds, label) {
  let timer
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(Error(label + ' exceeded ' + milliseconds + ' ms')), milliseconds)
    })])
  } finally {
    clearTimeout(timer)
  }
}

export function options(argv) {
  const { values } = parseArgs({ args: argv, options: {
    profile: { type: 'string' }, out: { type: 'string' }, 'password-file': { type: 'string' },
    browser: { type: 'string' }, source: { type: 'string', default: 'rig_clients' },
    lan: { type: 'string' }, 'contract-rev': { type: 'string' }, help: { type: 'boolean' },
    'wsl-distro': { type: 'string' },
    'navigation-mode': { type: 'string', default: 'rapid' },
  } })
  if (values.help) return { help: true }
  for (const key of ['profile', 'out', 'password-file', 'browser', 'lan'])
    if (!values[key]) throw Error('--' + key + ' is required')
  if (!/^\d+$/.test(values.lan) || Number(values.lan) < 1 || Number(values.lan) > 5000)
    throw Error('--lan must be 1..5000 client IPs')
  if (values['contract-rev'] && !/^[1-9][0-9]*$/.test(values['contract-rev'])) throw Error('Invalid contract revision')
  if (!['rapid', 'settled'].includes(values['navigation-mode'])) throw Error('Navigation mode must be rapid or settled')
  if (!/^[A-Za-z0-9_]+$/.test(values.source)) throw Error('Invalid binding source')
  if (values['wsl-distro'] && (!/^[A-Za-z0-9_.-]+$/.test(values['wsl-distro']) || !values['password-file'].startsWith('/')))
    throw Error('WSL password reads require a distro name and an absolute Linux file path')
  return { ...values, lan: Number(values.lan) }
}

export function readPassword(opts) {
  if (!opts['wsl-distro']) return fs.readFileSync(opts['password-file'], 'utf8').trim()
  if (process.platform !== 'win32') throw Error('--wsl-distro is only for a Windows browser runner')
  try {
    return execFileSync('wsl.exe', ['-d', opts['wsl-distro'], '-u', 'root', '--exec', 'cat', '--', opts['password-file']],
      { encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], timeout: 15000 }).trim()
  } catch {
    throw Error('Could not read the private password file through WSL; secret output was not logged')
  }
}

export function target(profile) {
  const ports = { scale: [2222, 18080, 'bm-scale-s500'], upgrade: [2223, 18081, 'bm-upgrade-acceptance'] }
  const expected = ports[profile.role]
  if (!expected || profile.schema !== 1 || profile.host !== '127.0.0.1' || profile.port !== expected[0]
      || typeof profile.name !== 'string' || !profile.name.trim())
    throw Error('Use an explicit isolated scale or upgrade VM profile; production requires separate acceptance')
  if (profile.http !== `http://127.0.0.1:${expected[1]}`) throw Error('HTTP address does not match the selected VM profile')
  return { name: profile.name, ssh: `${profile.host}:${profile.port}`, http: profile.http, hostname: expected[2] }
}

export function pageProblem(value, { total, offset, limit, filtered = total }) {
  const count = Math.min(limit, Math.max(0, filtered - offset))
  return !value || value.ok === false || value.total !== total || value.filteredCount !== filtered
    || value.offset !== offset || value.limit !== limit || value.bindings?.length !== count
    || value.capped !== (offset + count < filtered)
}

// bindings has no read/auditing fields. Those are actual WAN-facts status
// from bm.wanbind.info, whose complete store has auditing:null.
export function bindingInfoProblem(reply) {
  const value = reply?.value
  return !value || typeof value !== 'object' || Array.isArray(value)
    || value.ok === false
    || value.read !== true || value.complete !== true || value.auditing !== null
}

// Witnesses are captured at the Playwright request event, before a response.
// Navigation increments a generation even when Playwright reuses its Frame.
// Only safe attribution is retained; never request bodies, headers or tokens.
export class RequestWitnesses {
  #starts = new WeakMap()
  #documents = new WeakMap()
  #sequence = 0
  constructor(tag, now = () => performance.now()) { this.tag = tag; this.now = now }
  navigated(owner) {
    const generation = (this.#documents.get(owner) ?? 0) + 1
    this.#documents.set(owner, generation)
    return generation
  }
  start(request, phase) {
    const row = { sequence: ++this.#sequence, phase, startedMonotonicMs: this.now() }
    try {
      const owner = request.frame()
      Object.assign(row, { frameTag: this.tag(owner), framePath: new URL(owner.url()).pathname,
        documentGeneration: this.#documents.get(owner), ownerDetachedAtStart: owner.isDetached() })
    } catch { row.frameUnavailableAtStart = true }
    const witness = Object.freeze(row)
    this.#starts.set(request, witness)
    return witness
  }
  get(request) { return this.#starts.get(request) }
  checkpoint(owner) {
    return Object.freeze({ sequence: this.#sequence, checkpointMonotonicMs: this.now(),
      frameTag: this.tag(owner), framePath: new URL(owner.url()).pathname,
      documentGeneration: this.#documents.get(owner), ownerDetached: owner.isDetached() })
  }
  isCurrent(owner, checkpoint) {
    return !owner.isDetached() && this.tag(owner) === checkpoint.frameTag
      && new URL(owner.url()).pathname === checkpoint.framePath
      && this.#documents.get(owner) === checkpoint.documentGeneration
  }
}

// A successful arrival cannot turn an earlier request into the next poll.
// Require a recorded start strictly after the page checkpoint, in that exact
// observed document and frame. The arrival-index fence is additional only.
export function findBindingInfo(replies, since, checkpoint) {
  if (!Array.isArray(replies) || !Number.isInteger(since) || since < 0 || since > replies.length
    || !checkpoint || !Number.isSafeInteger(checkpoint.sequence) || checkpoint.sequence < 0
    || !Number.isFinite(checkpoint.checkpointMonotonicMs) || checkpoint.checkpointMonotonicMs < 0
    || typeof checkpoint.frameTag !== 'string' || !/^frame-[1-9][0-9]*$/.test(checkpoint.frameTag)
    || checkpoint.framePath !== '/bm/' || checkpoint.ownerDetached !== false
    || !Number.isSafeInteger(checkpoint.documentGeneration) || checkpoint.documentGeneration < 1) return undefined
  return replies.slice(since).findLast(row => row?.object === 'bm.wanbind' && row.method === 'info'
    && row.status === 0 && row.args && typeof row.args === 'object' && !Array.isArray(row.args)
    && row.requestStart?.phase === 'bindings' && row.requestStart.framePath === checkpoint.framePath
    && row.requestStart.frameTag === checkpoint.frameTag
    && row.requestStart.documentGeneration === checkpoint.documentGeneration
    && row.requestStart.ownerDetachedAtStart === false && row.requestStart.frameUnavailableAtStart !== true
    && Number.isSafeInteger(row.requestStart.sequence) && row.requestStart.sequence > checkpoint.sequence
    && Number.isFinite(row.requestStart.startedMonotonicMs)
    && row.requestStart.startedMonotonicMs >= checkpoint.checkpointMonotonicMs)
}

// bm/model/paging.uc compares WAN strings as lowercase lexical text, not
// natural numeric or locale-aware order. WANs are UCI names (A-Z/a-z/0-9/_)
// or the empty unavailable name. Equal WANs have no additional tie-breaker.
// Check page boundaries as well as rows, preserving each original id/IP/MAC/WAN.
export function bindingOrderProblem(pages, original, sort = 'wan') {
  if (!Array.isArray(original) || !original.length || original.length > 5000
    || !Array.isArray(pages) || pages.length !== Math.ceil(original.length / 500)
    || !['wan', '-wan'].includes(sort)) return true
  const expected = new Map()
  for (const row of original) {
    if (!row || typeof row !== 'object' || Array.isArray(row)
      || !['id', 'ip', 'mac'].every(key => typeof row[key] === 'string' && row[key])
      || typeof row.wan !== 'string' || !/^[A-Za-z0-9_]*$/.test(row.wan) || expected.has(row.id)) return true
    expected.set(row.id, row)
  }
  const seen = new Set(), sign = sort === '-wan' ? -1 : 1
  let previous
  for (let i = 0; i < pages.length; i++) {
    const page = pages[i]
    if (!Array.isArray(page?.bindings)
      || pageProblem(page, { total: original.length, offset: i * 500, limit: 500 }) || page.sort !== sort) return true
    for (const row of page.bindings) {
      const was = expected.get(row?.id)
      if (!row || typeof row !== 'object' || Array.isArray(row) || !was || seen.has(row.id)
        || !['id', 'ip', 'mac', 'wan'].every(key => row[key] === was[key])) return true
      const value = row.wan.toLowerCase()
      if (previous !== undefined && sign * (previous < value ? -1 : previous > value ? 1 : 0) > 0) return true
      previous = value; seen.add(row.id)
    }
  }
  return seen.size !== expected.size
}

export function redact(message, password = '') {
  let text = String(message).replace(/\b[a-f0-9]{32}\b/gi, '[session]')
  if (password) text = text.split(password).join('[password]')
  return text
}

export function prepareOutput(out, repo) {
  const resolved = path.resolve(out), relative = path.relative(repo, resolved)
  if (!relative || (!relative.startsWith('..' + path.sep) && !path.isAbsolute(relative)))
    throw Error('Evidence belongs outside the public repository')
  fs.mkdirSync(resolved, { recursive: false, mode: 0o700 })
  return resolved
}

export class FrameReadAbandoned extends Error {
  constructor() { super('Read abandoned when its frame was removed by the planned navigation') }
}

/** An abandoned read is never a successful RPC or data sample. Only a
 * positively observed frame removal before the deadline can retire its
 * collector. Hash/route changes or unrelated frame removal do not qualify. */
export function navigationAbandonsRead(row, event, departure, deadlineMs = 15000) {
  const safeReads = new Set(['update_status', 'readiness', 'config_list', 'tune_get', 'capacity'])
  const start = Date.parse(row.startedAt), left = Date.parse(departure?.at), removed = Date.parse(event?.at)
  return row.kind === 'json' && row.method === 'POST' && /^\/ubus\/?$/.test(row.path)
    && row.framePath === '/bm/' && row.ownerDetachedAtStart === false && !row.finishedAt && !row.error
    && !!row.frameTag && row.frameTag === event?.frameTag && row.frameTag === departure?.frameTag
    && event.kind === 'detached' && event.phase === 'left-services'
    && departure.path === '/cgi-bin/luci/admin/status/overview'
    && start <= left && left <= removed && removed - start < deadlineMs
    && Array.isArray(row.methods) && row.methods.length > 0
    && row.methods.every(([object, method]) => (object === 'bm.agent' && safeReads.has(method))
      || (object === 'bm.wanbind' && method === 'bindings'))
}
