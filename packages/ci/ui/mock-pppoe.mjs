// mock-pppoe.mjs - the mock router's bm.pppoe answers for the PPPoE pages
// (T78), over the router's own `store`: pools a page creates, edits and
// deletes are what the next read answers, and the five session actions move
// the sessions they name. Scenario `5000` gives the router ten pools of five
// hundred members - a pool page is one page of 500, and "all sessions" pages
// through 5000. Credentials: `info` answers the pool-level account name the
// way the daemon does (the contract's CREDENTIAL note) and never a password;
// the pages are what must not draw it.

const BOOT = Date.now() - 3_600_000
const sec = (ms) => Math.floor(ms / 1000)
const MAX_MEMBERS = 500

const STATUSES = ['up', 'up', 'up', 'up', 'up', 'up', 'up', 'up', 'dialing', 'error', 'stopped']

function member(pool, index) {
  const vlan = pool.firstVlan + index
  return {
    vlan,
    username: pool.mode === 'single' ? `${pool.id}-${vlan}` : '',
    password: pool.mode === 'single' ? 'not-a-real-password' : '',
    enabled: true,
    status: STATUSES[(vlan * 7) % STATUSES.length],
    since: sec(BOOT) + (vlan % 900)
  }
}

function pool(id, label, firstVlan, count, mode, extra = {}) {
  const made = {
    id,
    mode,
    label,
    prefix: id,
    carrier: 'eth1',
    carrier_mode: 'vlan',
    mac_mode: 'auto',
    username: mode === 'multi' ? `${id}-shared-account` : '',
    password: mode === 'multi' ? 'not-a-real-password' : '',
    table_base: 10000 + firstVlan * 10,
    service: '',
    ac: '',
    ac_mac: '',
    mtu: 0,
    keepalive: '',
    ipv6: 'auto',
    peerdns: true,
    dns: [],
    defaultroute: false,
    host_uniq: '',
    demand: 0,
    padi_attempts: 0,
    padi_timeout: 0,
    pppd_options: '',
    zone: 'bmwanpool',
    masq: true,
    mtu_fix: true,
    lan_forward: true,
    createdAt: sec(BOOT) - 86_400 * 3,
    firstVlan,
    members: [],
    ...extra
  }
  made.members = Array.from({ length: count }, (_, i) => member(made, i))
  return made
}

export function pppoeState(store, scenario) {
  if (!store.pppoe) {
    const pools =
      scenario === '5000'
        ? Array.from({ length: 10 }, (_, i) => pool(`pool${i + 1}`, `Pool ${i + 1}`, 101 + i * 500, MAX_MEMBERS, i % 2 ? 'single' : 'multi'))
        : [pool('fpt', 'FPT fibre', 101, 32, 'multi'), pool('vnpt', 'VNPT', 201, 16, 'single')]
    store.pppoe = {
      pools,
      legacy: scenario === '5000' ? [] : [{ id: 'old1', prefix: 'wan', carrier: 'eth1', seqFrom: 1, seqTo: 8, count: 8, tableBase: 1000 }],
      settings: { enabled: true, counter_interval: 5, redial_after: 30, redial_batch: 8 },
      reconciles: 0
    }
  }
  return store.pppoe
}

const tally = (one) => {
  const count = (status) => one.members.filter((m) => m.status === status).length
  return { members: one.members.length, up: count('up'), dialing: count('dialing'), down: count('down'), error: count('error'), stopped: count('stopped'), unwritten: count('unwritten') }
}

function infoEntry(one, withMembers) {
  const { firstVlan: _first, members, password, ...fields } = one
  const entry = {
    ...fields,
    hasPassword: one.mode === 'multi' ? password.length > 0 : members.some((m) => m.password.length > 0),
    ...tally(one),
    rate: { rxBps: tally(one).up * 180_000, txBps: tally(one).up * 22_000 }
  }
  if (withMembers) entry.memberList = members.map((m) => ({ vlan: m.vlan, username: m.username }))
  return entry
}

function info(args, { now, store, scenario }) {
  const state = pppoeState(store, scenario)
  const members = state.pools.reduce((sum, one) => sum + one.members.length, 0)
  return {
    name: 'bm-pppoe',
    release: '2.6.0',
    apiVersion: 6,
    router: { flowOffload: store.agent?.tune?.flow_offload ?? false, memAvailableKb: 1_413_120, memTotalKb: 2_048_000, members },
    blind: null,
    read: true,
    complete: true,
    auditing: {},
    settings: { ...state.settings },
    started: sec(BOOT),
    uptime: sec(now() - BOOT),
    pools: state.pools.map((one) => infoEntry(one, args.members === true)),
    legacy: state.legacy.map((one) => ({ ...one }))
  }
}

// ------------------------------------------------------------ sessions

function sessionRows(state, id) {
  const rows = []
  for (const one of state.pools) {
    if (id && one.id !== id) continue
    for (const m of one.members) {
      const up = m.status === 'up'
      rows.push({
        pool: one.id,
        section: `${one.prefix}${m.vlan}`,
        vlan: m.vlan,
        device: `${one.carrier}.${m.vlan}`,
        username: m.username || one.username,
        mac: `02:bm:00:${String(m.vlan % 100).padStart(2, '0')}:00:01`.replace('bm', '42'),
        status: m.enabled ? m.status : 'stopped',
        autostart: m.enabled,
        uptime: up ? 600 + (m.vlan % 3600) : 0,
        ip: up ? `100.70.${Math.floor(m.vlan / 250)}.${(m.vlan % 250) + 1}` : '',
        table: one.table_base + m.vlan,
        errorCode: m.status === 'error' ? 'AUTH_FAILED' : '',
        rxBps: up ? 150_000 + (m.vlan % 50) * 1_000 : 0,
        txBps: up ? 20_000 + (m.vlan % 30) * 500 : 0,
        redials: m.vlan % 4
      })
    }
  }
  return rows
}

const SESSION_SORT = ['section', 'pool', 'vlan', 'status', 'uptime', 'ip']
const SESSION_FILTER = ['section', 'pool', 'device', 'status', 'ip', 'errorCode']

function page(rows, args, sortKeys, filterFields, max) {
  const filter = typeof args.filter === 'string' ? args.filter.toLowerCase() : ''
  const kept = filter ? rows.filter((row) => filterFields.some((key) => String(row[key] ?? '').toLowerCase().includes(filter))) : rows
  const sort = typeof args.sort === 'string' ? args.sort : ''
  const key = sort.replace(/^-/, '')
  const honoured = sortKeys.includes(key) ? sort : ''
  const sorted = honoured
    ? [...kept].sort((a, b) => {
        const x = a[key]
        const y = b[key]
        const order = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y))
        return sort.startsWith('-') ? -order : order
      })
    : kept
  const limit = Number.isInteger(args.limit) ? Math.min(Math.max(1, args.limit), max) : max
  const offset = Number.isInteger(args.offset) ? Math.max(0, args.offset) : 0
  return { rows: sorted.slice(offset, offset + limit), total: rows.length, filtered: kept.length, offset, limit, sort: honoured }
}

function sessions(args, { store, scenario }) {
  const state = pppoeState(store, scenario)
  const id = typeof args.id === 'string' ? args.id : ''
  if (id && !state.pools.some((one) => one.id === id)) return { ok: false, reason: `no pool called ${id}` }
  const scope = typeof args.scope === 'string' ? args.scope : 'all'
  let rows = sessionRows(state, id)
  if (scope === 'up') rows = rows.filter((row) => row.status === 'up')
  else if (scope === 'down') rows = rows.filter((row) => row.status !== 'up')
  else if (scope === 'attention') rows = rows.filter((row) => row.status === 'error' || row.status === 'unwritten')
  const got = page(rows, args, SESSION_SORT, SESSION_FILTER, MAX_MEMBERS)
  return { ok: true, sessions: got.rows, total: got.total, filtered: got.filtered, offset: got.offset, limit: got.limit, sort: got.sort, truncated: false, capped: false, read: true, complete: true, auditing: {}, blind: null }
}

const CARRIERS = [
  { name: 'eth1', up: true, macaddr: '52:54:00:12:34:01' },
  { name: 'eth2', up: true, macaddr: '52:54:00:12:34:02' },
  { name: 'eth3', up: false, macaddr: '52:54:00:12:34:03' },
  { name: 'lan1', up: true, macaddr: '52:54:00:12:34:04' }
]

function carriers(args, { scenario }) {
  const list = scenario === '5000' ? Array.from({ length: 5000 }, (_, i) => ({ name: `eth${i + 1}`, up: i % 9 !== 0, macaddr: `52:54:00:${String(Math.floor(i / 256) % 100).padStart(2, '0')}:${String(i % 100).padStart(2, '0')}:01` })) : CARRIERS
  const got = page(list, args, ['name', 'up'], ['name', 'macaddr'], 500)
  return { ok: true, carriers: got.rows, total: got.total, filtered: got.filtered, offset: got.offset, limit: got.limit, sort: got.sort, capped: false, truncated: false }
}

// ------------------------------------------------------ check and write

const KEYS = ['mode', 'label', 'prefix', 'carrier', 'carrier_mode', 'mac_mode', 'username', 'password', 'table_base', 'service', 'ac', 'ac_mac', 'mtu', 'keepalive', 'ipv6', 'peerdns', 'dns', 'defaultroute', 'host_uniq', 'demand', 'padi_attempts', 'padi_timeout', 'pppd_options', 'zone', 'masq', 'mtu_fix', 'lan_forward']

/** The daemon's own gate, the part a page can meet: names, carrier, members, and the credential a mode needs. */
function findings(state, id, spec, editing) {
  const out = []
  const error = (label, detail) => out.push({ level: 'error', label, detail })
  if (!/^[a-z][a-z0-9_]{0,15}$/.test(id)) error('Pool name', `"${id}" has to start with a letter and hold only a-z, 0-9 and _ (16 at most)`)
  if (!editing && state.pools.some((one) => one.id === id)) error('Pool name', `a pool called ${id} already exists - edit it instead`)
  if (spec.carrier !== undefined && !CARRIERS.some((one) => one.name === spec.carrier)) error('Carrier', `${spec.carrier} is not a device this router has`)
  const members = Array.isArray(spec.members) ? spec.members : null
  if (!editing && (!members || !members.length)) error('Members', 'a pool needs at least one member')
  if (members && members.length > MAX_MEMBERS) error('Members', `a pool holds at most ${MAX_MEMBERS} members, not ${members.length}`)
  for (const row of members ?? []) {
    if (!Number.isInteger(row?.vlan) || row.vlan < 0 || row.vlan > 4094) error('Members', `VLAN ${String(row?.vlan)} is outside 0-4094`)
  }
  const mode = spec.mode ?? state.pools.find((one) => one.id === id)?.mode ?? 'multi'
  if (!editing && mode === 'multi' && !spec.username) error('Username', 'a shared-account pool needs its account name')
  if (!editing && mode === 'single' && (members ?? []).some((row) => !row.user || !row.pass)) error('Members', 'every member of a per-VLAN pool needs its own account and password')
  if (spec.mtu !== undefined && spec.mtu !== 0 && (spec.mtu < 576 || spec.mtu > 9200)) error('MTU', 'has to be 576 to 9200, or 0 for the default')
  return out
}

function specOf(args) {
  const spec = {}
  for (const key of [...KEYS, 'members']) if (key in args) spec[key] = args[key]
  return spec
}

function poolCheck(args, { store, scenario }) {
  const state = pppoeState(store, scenario)
  const id = String(args.id ?? '')
  const editing = state.pools.some((one) => one.id === id)
  const found = findings(state, id, specOf(args), editing)
  return { ok: !found.some((one) => one.level === 'error'), findings: found, router: info({ members: false }, { now: Date.now, store, scenario }).router }
}

function applyMembers(target, rows) {
  const before = new Map(target.members.map((m) => [m.vlan, m]))
  target.members = rows.map((row) => {
    const was = before.get(row.vlan)
    return {
      vlan: row.vlan,
      username: row.user || was?.username || '',
      password: row.pass || was?.password || '',
      enabled: was?.enabled ?? true,
      status: was?.status ?? 'dialing',
      since: was?.since ?? sec(Date.now())
    }
  }).sort((a, b) => a.vlan - b.vlan)
}

function poolAdd(args, context) {
  const state = pppoeState(context.store, context.scenario)
  const checked = poolCheck(args, context)
  if (!checked.ok) return { ok: false, reason: 'the router would not create that pool', findings: checked.findings }
  const spec = specOf(args)
  const made = pool(String(args.id), '', 0, 0, spec.mode ?? 'multi', { createdAt: Math.floor(Date.now() / 1000) })
  for (const key of KEYS) if (key in spec) made[key] = spec[key]
  applyMembers(made, spec.members ?? [])
  state.pools.push(made)
  return { ok: true, id: made.id, created: made.createdAt, findings: checked.findings }
}

function poolSet(args, context) {
  const state = pppoeState(context.store, context.scenario)
  const target = state.pools.find((one) => one.id === args.id)
  if (!target) return { ok: false, reason: `no pool called ${String(args.id)}` }
  const checked = poolCheck(args, context)
  if (!checked.ok && args.force !== true) return { ok: false, reason: 'the router would not write that pool', findings: checked.findings }
  const spec = specOf(args)
  for (const key of KEYS) {
    if (!(key in spec)) continue
    if ((key === 'username' || key === 'password') && !spec[key]) continue
    target[key] = spec[key]
  }
  if (Array.isArray(spec.members)) applyMembers(target, spec.members)
  return { ok: true, id: target.id, findings: checked.findings }
}

function poolDelete(args, { store, scenario }) {
  const state = pppoeState(store, scenario)
  const id = String(args.id ?? '')
  const legacy = state.legacy.find((one) => one.id === id)
  if (legacy) {
    state.legacy = state.legacy.filter((one) => one !== legacy)
    return { ok: true, id, removed: legacy.count, legacy: true }
  }
  const target = state.pools.find((one) => one.id === id)
  if (!target) return { ok: false, reason: `no pool called ${id}` }
  state.pools = state.pools.filter((one) => one !== target)
  return { ok: true, id, removed: target.members.length, legacy: false }
}

const NEXT = { up: 'dialing', down: 'stopped', redial: 'dialing', enable: 'dialing', disable: 'stopped' }

function action(args, { store, scenario }) {
  const state = pppoeState(store, scenario)
  const verb = String(args.action ?? '')
  if (!(verb in NEXT)) return { ok: false, reason: `"${verb}" is not one of up, down, redial, enable, disable` }
  const wanted = Array.isArray(args.sections) ? args.sections.map(String) : null
  const id = typeof args.id === 'string' ? args.id : ''
  if (!wanted && !id) return { ok: false, reason: 'name the sessions, or the pool' }
  if (wanted && wanted.length > MAX_MEMBERS) return { ok: false, reason: `at most ${MAX_MEMBERS} sessions per call, not ${wanted.length}` }
  const done = []
  const skipped = []
  for (const one of state.pools) {
    if (id && one.id !== id) continue
    for (const m of one.members) {
      const section = `${one.prefix}${m.vlan}`
      if (wanted && !wanted.includes(section)) continue
      if (verb === 'enable') m.enabled = true
      if (verb === 'disable') m.enabled = false
      m.status = NEXT[verb]
      done.push(section)
    }
  }
  for (const section of wanted ?? []) if (!done.includes(section)) skipped.push(section)
  return { ok: true, action: verb, pool: id, sections: done, skipped }
}

/** The daemon's own bounds (`bm/pppoe/model/settings.uc` `BOUNDS`), checked the way it checks them. */
const SETTING_BOUNDS = { counter_interval: [1, 300], redial_after: [0, 86400], redial_batch: [1, 500] }

function settingsSet(args, { store, scenario }) {
  const state = pppoeState(store, scenario)
  for (const [key, [low, high]] of Object.entries(SETTING_BOUNDS)) {
    if (key in args && (!Number.isInteger(args[key]) || args[key] < low || args[key] > high)) {
      return { ok: false, reason: `${key} has to be a whole number from ${low} to ${high}` }
    }
  }
  for (const key of ['enabled', ...Object.keys(SETTING_BOUNDS)]) if (key in args) state.settings[key] = args[key]
  return { ok: true, settings: { ...state.settings } }
}

function reconcile(_args, { store, scenario }) {
  const state = pppoeState(store, scenario)
  state.reconciles++
  for (const one of state.pools) for (const m of one.members) if (m.status === 'dialing') m.status = 'up'
  return { ok: true, pools: state.pools.length }
}

export const pppoeAnswers = {
  'bm.pppoe info': info,
  'bm.pppoe sessions': sessions,
  'bm.pppoe carriers': carriers,
  'bm.pppoe pool_check': poolCheck,
  'bm.pppoe pool_add': poolAdd,
  'bm.pppoe pool_set': poolSet,
  'bm.pppoe pool_delete': poolDelete,
  'bm.pppoe action': action,
  'bm.pppoe reconcile': reconcile,
  'bm.pppoe settings_set': settingsSet
}
