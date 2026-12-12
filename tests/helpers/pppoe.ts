/**
 * The router's own `bm.pppoe`, faked in the `fakeWanbind` style.
 *
 * `agent/pppoe.ts`'s `poolCheck`/`poolCreate`/`poolSet` push the spec as a
 * 0600 file over a SEPARATE `mktemp`/`cat >` round trip and call the daemon
 * with only `{id, source, force?}` - the spec's own fields never reach this
 * fake, the same way they never reach `ubus`'s own policy for that call. A
 * test that needs `pool_check`/`pool_create`/`pool_set` to answer as though it
 * had actually read a spec has to intercept that file push itself, the way
 * `tests/unit/openwrt-pppoe-guards.test.ts`'s own hand-rolled router already
 * does; this fake's defaults answer only what `{id, source, force}` alone can
 * honestly decide.
 */
import type { ModuleExecResult } from '@shared/modules'
import type { PoolCarrier, PoolInfoEntry, PoolLegacyEntry, PoolRow, PoolSettings } from '../../openwrt/main/agent'
import { contractApiVersion, guardRoute, minimalReply, page, parseUbusCall, policyRefusal, type GuardBus } from './contract'

/** `bm.pppoe action`'s closed vocabulary - `ctl/actions.uc:85-86`. */
const POOL_ACTIONS = ['up', 'down', 'redial', 'enable', 'disable']

/** What `settings_get`/`settings_set` read and write, `ctl/settings.uc get()`. */
export const DEFAULT_POOL_SETTINGS: PoolSettings = {
  enabled: true,
  counter_interval: 5,
  redial_after: 120,
  redial_batch: 20
}

/** One pool as `info` reports it, everything a fresh multi-mode pool answers with. */
export function poolInfoEntry(over: Partial<PoolInfoEntry> = {}): PoolInfoEntry {
  return {
    id: 'fpt1',
    mode: 'multi',
    label: '',
    prefix: 'fpt',
    carrier: 'eth1',
    carrier_mode: 'vlan',
    mac_mode: 'auto',
    username: 'u@isp',
    hasPassword: true,
    table_base: 10_000,
    service: '',
    ac: '',
    ac_mac: '',
    mtu: 0,
    keepalive: '',
    ipv6: '0',
    peerdns: false,
    dns: [],
    defaultroute: true,
    host_uniq: '',
    demand: 0,
    padi_attempts: 0,
    padi_timeout: 0,
    pppd_options: '',
    zone: 'bmwanpool',
    masq: true,
    mtu_fix: true,
    lan_forward: true,
    memberList: [],
    members: 0,
    up: 0,
    dialing: 0,
    down: 0,
    error: 0,
    stopped: 0,
    unwritten: 0,
    createdAt: 1_700_000_000,
    rate: { rxBps: 0, txBps: 0 },
    ...over
  }
}

/** One session row, `model/sessions.uc pushRow()`. */
export function poolSessionRow(over: Partial<PoolRow> = {}): PoolRow {
  return {
    pool: 'fpt1',
    section: 'fpt101',
    vlan: 101,
    device: 'eth1.101',
    username: 'u@isp',
    mac: '',
    status: 'up',
    autostart: true,
    uptime: 3_600,
    ip: '100.64.0.1',
    table: 10_001,
    errorCode: '',
    rxBps: 0,
    txBps: 0,
    redials: 0,
    ...over
  }
}

/** One carrier, `ctl/carriers.uc list()`. */
export function poolCarrier(over: Partial<PoolCarrier> = {}): PoolCarrier {
  return { name: 'eth1', up: true, macaddr: '00:11:22:33:44:55', ...over }
}

// ------------------------------------------------------------------ state

export interface PppoeBlindState {
  since: number
  failures: number
  loggedAt: number
}

/** Everything the daemon would answer from, as one object a test may edit. */
export interface PppoeState {
  /**
   * The guard record this daemon reaches over the bus, or null.
   *
   * Null is a router whose `bm.agent` is not answering, which is a real state
   * rather than a test convenience: §5.2's last row says the write still has
   * to land. A test that wants the guard modelled hands this `fakeAgent`'s own
   * `guardBus()`, so the two fakes talk about one snapshot.
   */
  guard: GuardBus | null
  /**
   * The daemon's own `apiVersion` - what `info` answers and what
   * `policyRefusal` checks every call's arguments against. Defaults to the
   * contract file's own current version (6 today).
   */
  apiVersion: number
  release: string
  settings: PoolSettings
  pools: PoolInfoEntry[]
  legacy: PoolLegacyEntry[]
  /** `sessions`'s source rows, every pool's members in one array. */
  sessions: PoolRow[]
  carriers: PoolCarrier[]
  /** `info`/`sessions`'s completeness pair [F16] - both false while the audit has not been round once. */
  read: boolean
  complete: boolean
  blind: PppoeBlindState | null
}

export interface PppoeCall {
  verb: string
  args: Record<string, unknown>
}

export type PppoeAnswer = (args: Record<string, unknown>, state: PppoeState) => unknown | ModuleExecResult

export interface PppoeDaemon {
  state: PppoeState
  calls: PppoeCall[]
  answer(command: string): ModuleExecResult | null
  on(verb: string, answer: PppoeAnswer): void
  payloads(verb: string): Array<Record<string, unknown>>
  count(verb: string): number
}

const OK = (stdout = ''): ModuleExecResult => ({ code: 0, stdout, stderr: '' })

function isExecResult(value: unknown): value is ModuleExecResult {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as ModuleExecResult).code === 'number' &&
    typeof (value as ModuleExecResult).stdout === 'string'
  )
}

/** Every scope `sessions` recognises but `up`/`down`/`attention` - member order, no narrowing. */
function inScope(row: PoolRow, scope: string): boolean {
  if (scope === 'up') return row.status === 'up'
  if (scope === 'down') return row.status !== 'up'
  // `sessions.uc:496-507`: attention is error and unwritten, and neither is the
  // complement of the other half of this ladder.
  if (scope === 'attention') return row.status === 'error' || row.status === 'unwritten'
  return true
}

/** A daemon whose answers come from `seed`, with everything else at its default - one empty router. */
export function fakePppoe(seed: Partial<PppoeState> = {}): PppoeDaemon {
  const state: PppoeState = {
    guard: seed.guard ?? null,
    apiVersion: seed.apiVersion ?? contractApiVersion('bm.pppoe'),
    release: seed.release ?? '2.6.0',
    settings: seed.settings ?? { ...DEFAULT_POOL_SETTINGS },
    pools: seed.pools ?? [],
    legacy: seed.legacy ?? [],
    sessions: seed.sessions ?? [],
    carriers: seed.carriers ?? [],
    read: seed.read ?? true,
    complete: seed.complete ?? true,
    blind: seed.blind ?? null
  }

  const calls: PppoeCall[] = []
  const overrides = new Map<string, PppoeAnswer>()

  const routerFacts = (): Record<string, unknown> => ({
    flowOffload: null,
    memAvailableKb: null,
    memTotalKb: null,
    members: state.pools.reduce((sum, pool) => sum + pool.members, 0)
  })

  const defaults: Record<string, PppoeAnswer> = {
    info: (args) => {
      // `ctl/sessions.uc info()`: absent `members` means yes; only `members:
      // false` drops the per-member list (:298-321).
      const withMembers = args.members !== false
      const pools = state.pools.map((pool) => {
        if (withMembers) return pool
        const { memberList: _drop, ...rest } = pool
        return rest as PoolInfoEntry
      })
      return {
        name: 'bm-pppoe-pool',
        release: state.release,
        apiVersion: state.apiVersion,
        router: routerFacts(),
        blind: state.blind,
        read: state.read,
        complete: state.complete,
        auditing: null,
        settings: state.settings,
        started: 1_700_000_000,
        uptime: 600,
        pools,
        legacy: state.legacy
      }
    },
    sessions: (args) => {
      const id = String(args.id ?? '')
      const scope = String(args.scope ?? '')
      const narrowed = state.sessions.filter(
        (row) => (!id || row.pool === id) && inScope(row, scope)
      )
      // `ctl/sessions.uc rows()`: always fully windowed (default=max=legacy=
      // ROW_LIMIT), `filtered`/`truncated` are `window()`'s own field names.
      const { rows, envelope } = page('bm.pppoe', 'sessions', args, narrowed)
      return {
        sessions: rows,
        blind: state.blind,
        read: state.read,
        complete: state.complete,
        auditing: null,
        ...envelope
      }
    },
    carriers: (args) => {
      const { rows, envelope } = page('bm.pppoe', 'carriers', args, state.carriers)
      return { ok: true, carriers: rows, ...envelope }
    },
    // `id`/`source` only - see the file header on why the spec itself is
    // invisible here.
    pool_check: (args) => {
      const id = String(args.id ?? '')
      if (!id) {
        return { ok: false, findings: [{ level: 'error', label: 'name the pool', detail: '' }] }
      }
      return { ok: true, findings: [], router: routerFacts() }
    },
    pool_create: (args) => {
      const id = String(args.id ?? '')
      const source = String(args.source ?? '')
      if (!id || !source) {
        return { ok: false, reason: 'name the pool and the file to read it from', findings: [] }
      }
      if (!state.pools.some((pool) => pool.id === id)) {
        state.pools.push(poolInfoEntry({ id }))
      }
      return { ok: true, id, created: 1, findings: [] }
    },
    pool_set: (args) => {
      const id = String(args.id ?? '')
      const at = state.pools.findIndex((pool) => pool.id === id)
      if (at < 0) return { ok: false, reason: `no pool called ${id}`, findings: [] }
      return { ok: true, id, changed: { added: [], removed: [], rewritten: 0 }, findings: [] }
    },
    pool_delete: (args) => {
      const id = String(args.id ?? '')
      const before = state.pools.length
      state.pools = state.pools.filter((pool) => pool.id !== id)
      const removed = before - state.pools.length
      return removed > 0
        ? { ok: true, id, removed }
        : { ok: false, id, removed: 0, reason: `no pool called ${id}` }
    },
    action: (args) => {
      const action = String(args.action ?? '')
      if (!POOL_ACTIONS.includes(action)) {
        return { ok: false, action, pool: '', sections: [], skipped: [], reason: 'unknown action' }
      }
      const id = String(args.id ?? '')
      const explicit = Array.isArray(args.sections) ? args.sections.map((one) => String(one)) : []
      // Naming the pool fills the section list from the pool's own sessions
      // (`ctl/actions.uc:54-61`).
      const sections = explicit.length
        ? explicit
        : state.sessions.filter((row) => !id || row.pool === id).map((row) => row.section)
      return { ok: true, action, pool: id, sections, skipped: [], reason: '' }
    },
    settings_set: (args) => {
      for (const [key, value] of Object.entries(args)) {
        if (key in state.settings) {
          ;(state.settings as unknown as Record<string, unknown>)[key] = value
        }
      }
      return { ok: true, settings: state.settings }
    },
    reconcile: () => ({ ok: true, pools: state.pools.length })
  }

  return {
    state,
    calls,
    on: (verb, answerFor) => {
      overrides.set(verb, answerFor)
    },
    payloads: (verb) => calls.filter((call) => call.verb === verb).map((call) => call.args),
    count: (verb) => calls.filter((call) => call.verb === verb).length,
    answer: (command) => {
      const call = parseUbusCall('bm.pppoe', command)
      if (!call) return null
      calls.push(call)
      const refusal = policyRefusal('bm.pppoe', call.verb, call.args, state.apiVersion)
      if (refusal) return refusal
      const step = guardRoute(state.guard, call.verb, call.args, 'bm.pppoe', state.apiVersion)
      if (step.refuse) {
        return OK(JSON.stringify({ ok: false, reason: step.refuse, guard: { armed: false } }))
      }
      const handler = overrides.get(call.verb) ?? defaults[call.verb]
      if (!handler) return OK(JSON.stringify(minimalReply('bm.pppoe', call.verb)))
      const reply = handler(call.args, state)
      if (isExecResult(reply)) return reply
      // A ubus method with nothing to say answers with no body at all.
      if (reply === undefined) return OK('')
      // The guard record rides on the reply the controller built, exactly as
      // `bm/ctl/guarded.uc under()` copies it on: `ok` is whatever the verb
      // decided and the record is added beside it.
      const body =
        step.guard && typeof reply === 'object' && reply !== null && !Array.isArray(reply)
          ? { ...(reply as Record<string, unknown>), guard: step.guard }
          : reply
      return OK(JSON.stringify(body))
    }
  }
}
