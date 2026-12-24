// mock-wanbind-monitor.mjs - the mock router's bm.wanbind answers for the
// monitor and the settings page (T80), over the same `store` as
// mock-wanbind.mjs: the rule table is built from what that module holds - the
// instances, their seated clients, the hand-placed bindings, the WANs - so a
// binding written on one page is a rule on the other. `flush` takes this
// package's rules off until `reconcile` puts them back, and `verify` in
// between says which ones are missing; `settings_set` moves the numbers the
// next rule table is cut from. Scenario `5000`: five thousand clients, five
// thousand WANs with netifd's three rules each, and one stranger inside the
// instance's band.

import { armGuard } from './mock-guard.mjs'
import { DIRECT_SPAN, LOCAL_SPAN, settingsOf, settingsReply, wanbindState } from './mock-wanbind.mjs'

const sec = (ms) => Math.floor(ms / 1000)

const LAN_CIDRS = { lan: '192.168.1.0/24', guest: '192.168.20.0/24' }
const MAX_PREF = 2147483647
const MAX_TABLE = 65535

// ---------------------------------------------------------------- settings

function settingsGet(_args, { store, scenario }) {
  return settingsReply(wanbindState(store, scenario))
}

const NUMBERS = ['interval', 'direct_pref_base', 'rule_pref_base', 'catch_all_pref_base', 'catch_all_table', 'wan_table_base', 'wan_warn_uptime', 'wan_error_grace', 'release_grace', 'local_pref_base']

/** The refusals `ctl/settings.uc refusalOf()` answers before it arms anything, each naming its key first. */
function refusalOf(want) {
  if (want.interval < 5 || want.interval > 3600) return `interval ${want.interval} is outside 5-3600. Below 5 a full pass on a large LAN would overlap the one before it, and nothing here changes that fast`
  if (want.direct_pref_base < 1 || want.direct_pref_base + DIRECT_SPAN - 1 > MAX_PREF) return `direct_pref_base ${want.direct_pref_base} cannot hold the ${DIRECT_SPAN} ip rule priorities a binding band is`
  if (want.rule_pref_base < 1 || want.rule_pref_base > MAX_PREF) return `rule_pref_base ${want.rule_pref_base} is not an ip rule priority`
  if (want.direct_pref_base + DIRECT_SPAN > want.rule_pref_base) {
    return `direct_pref_base ${want.direct_pref_base} opens a band of ${DIRECT_SPAN} that reaches ${want.direct_pref_base + DIRECT_SPAN - 1}, which is not below rule_pref_base ${want.rule_pref_base}. A binding numbered up there is adopted by an instance as one of its own client assignments, found to have no lease behind it, and deleted on the next pass`
  }
  if (want.catch_all_pref_base - want.rule_pref_base < 64) {
    return `only ${want.catch_all_pref_base - want.rule_pref_base} ip rule priorities between rule_pref_base ${want.rule_pref_base} and catch_all_pref_base ${want.catch_all_pref_base}; at least 64 are needed, and that number is also the most clients one instance could seat`
  }
  if (want.local_pref_base < 1 || want.local_pref_base + LOCAL_SPAN - 1 > MAX_PREF) return `local_pref_base ${want.local_pref_base} cannot hold the ${LOCAL_SPAN} ip rule priorities the LAN-local band is`
  if (want.local_pref_base + LOCAL_SPAN > want.direct_pref_base) {
    return `local_pref_base ${want.local_pref_base} opens a band of ${LOCAL_SPAN} that reaches ${want.local_pref_base + LOCAL_SPAN - 1}, which is not below direct_pref_base ${want.direct_pref_base}. The LAN-local rules have to be read before every binding, or a bound address is sent out of its WAN addressed to a network on the other side of this router`
  }
  if (want.catch_all_table < 1 || want.catch_all_table > MAX_TABLE) return `catch_all_table ${want.catch_all_table} is not a routing table number`
  if (want.catch_all_table === 254 || want.catch_all_table === 255) {
    return `catch_all_table ${want.catch_all_table} is the router's own main or local table; putting an \`unreachable default\` in it would take the router off the network`
  }
  if (want.wan_table_base < 1 || want.wan_table_base + 999 > MAX_TABLE) {
    return `wan_table_base ${want.wan_table_base} cannot hold the thousand routing table numbers a WAN is given one out of; the highest is ${MAX_TABLE}`
  }
  for (const key of ['wan_warn_uptime', 'wan_error_grace', 'release_grace']) {
    if (want[key] < 0 || want[key] > 86400) return `${key} ${want[key]} is not a number of seconds; 0 to 86400`
  }
  return null
}

function settingsSet(args, { store, scenario, now }) {
  const state = wanbindState(store, scenario)
  const before = settingsReply(state)
  const s = settingsOf(state)
  const want = { ...s }
  for (const key of NUMBERS) if (key in args) want[key] = Number(args[key])
  const enabled = 'enabled' in args ? args.enabled === true : state.enabled
  const lanLocal = 'lan_local' in args ? args.lan_local === true : s.lan_local
  const no = refusalOf(want)
  if (no) return { ok: false, reason: no, settings: before }
  Object.assign(s, want, { lan_local: lanLocal })
  // Switched off, the instances are not running and their rules are off the router (the daemon flushes them first).
  state.enabled = enabled
  let guard
  if (args.guard === 'arm') {
    armGuard(store, { now: now(), seconds: 300, snapshot: `${sec(now())}-guard-wanbind`, reason: 'WAN Binding settings' })
    guard = { armed: true, snapshot: store.guard.snapshot, deadline: sec(store.guard.deadline) }
  }
  return { ok: true, settings: settingsReply(state), ...(guard ? { guard } : {}) }
}

// ------------------------------------------------------------- the table

/** A WAN's peer address and its ifindex, made up once from its place in the list. */
function wanAddress(i) {
  return `100.64.${Math.floor(i / 250)}.${(i % 250) + 1}`
}

/**
 * Every ip rule the router holds, as the classifier would own them - one
 * object per kernel rule, with the owner and whose it is. `flushed` leaves out
 * what `flush` takes (this package's own and the holds) until a pass puts
 * them back.
 */
function ruleTable(state, scenario) {
  const s = settingsOf(state)
  const big = scenario === '5000'
  const rules = []
  const add = (pref, sel, table, owner, id = '', instance = '', extra = {}) =>
    rules.push({ pref, cidr: sel.cidr ?? '', dst: sel.dst ?? '', table, action: extra.action ?? 1, owner, id, instance, wan: extra.wan ?? '' })

  add(0, {}, 255, 'kernel')
  add(32766, {}, 254, 'kernel')
  add(32767, {}, 253, 'kernel')

  // netifd's three for every WAN carrying a table of its own.
  state.wans.forEach((name, i) => {
    const table = 1001 + i
    add(10000, { cidr: `${wanAddress(i)}/32` }, table, 'netifd', name, '', { wan: name })
    add(20000, { dst: `${wanAddress(i)}/32` }, table, 'netifd', name, '', { wan: name })
    add(90000 + i + 10, {}, table, 'netifd', name, '', { wan: name })
  })

  const ours = !state.flushed
  if (ours && s.lan_local) Object.values(LAN_CIDRS).forEach((cidr, k) => add(s.local_pref_base + k, { dst: cidr }, 254, 'local'))
  if (ours) {
    for (const one of state.manual) if (one.enabled && one.ip) add(one.pref, { cidr: `${one.ip}/32` }, one.table, 'manual', one.id, '', { wan: one.wan })
    if (state.enabled) {
      for (const one of state.configured) {
        if (!one.enabled) continue
        ;(state.seated[one.id] ?? []).forEach((client, i) => add(one.rulePrefBase + i, { cidr: `${client.ip}/32` }, 1001 + i, 'client', client.mac, one.id, { wan: client.wan }))
        add(one.catchAllPref, { cidr: LAN_CIDRS[one.lan] ?? LAN_CIDRS.lan }, one.catchAllTable, 'catch-all', one.id, one.id)
      }
    }
  }
  // Strangers: one read before everything this package writes, one over the
  // table the first instance parks addresses in - and, on the big router, one
  // inside the instance's own band.
  add(5000, { cidr: '192.168.1.0/24' }, 900, 'foreign')
  if (!state.flushed) add(40000, { cidr: '192.168.1.250/32' }, 3000, 'hold')
  if (big) add(25000, { cidr: '10.0.0.5/32' }, 900, 'foreign')
  return rules.sort((a, b) => a.pref - b.pref || (a.cidr < b.cidr ? -1 : a.cidr > b.cidr ? 1 : 0) || a.table - b.table)
}

const OURS = new Set(['manual', 'client', 'catch-all', 'local'])
const OWNERS = ['manual', 'client', 'catch-all', 'hold', 'netifd', 'local', 'kernel', 'foreign']

function selectorOf(rule) {
  if (rule.cidr) return `from ${rule.cidr}`
  if (rule.dst) return `to ${rule.dst}`
  return 'from all'
}

/** The bands the way `rules` answers them, and the two counts T80 added. */
function bandsOf(state, rules) {
  const s = settingsOf(state)
  const direct = { base: s.direct_pref_base, top: s.direct_pref_base + DIRECT_SPAN - 1 }
  const local = { base: s.local_pref_base, top: s.local_pref_base + LOCAL_SPAN - 1 }
  const instances = state.configured.map((one) => ({ id: one.id, base: one.rulePrefBase, top: one.catchAllPref - 1, catchAllPref: one.catchAllPref, catchAllTable: one.catchAllTable }))
  const inBand = (pref, band) => band.base >= 1 && pref >= band.base && pref <= band.top
  const all = [direct, local, ...instances]
  const foreign = rules.filter((rule) => rule.owner === 'foreign' && all.some((band) => inBand(rule.pref, band))).length
  const low = direct.base
  const before = rules.filter((rule) => rule.owner === 'foreign' && rule.pref < low && rule.cidr && rule.cidr.startsWith('192.168.1.'))
  const use = (band, id) => {
    const marks = new Map()
    for (const rule of rules) {
      if (!inBand(rule.pref, band)) continue
      const mine = OURS.has(rule.owner)
      if (mine || !marks.has(rule.pref)) marks.set(rule.pref, mine ? 'ours' : 'others')
    }
    const ours = [...marks.values()].filter((v) => v === 'ours').length
    return { id, base: band.base, top: band.top, span: band.base >= 1 && band.top >= band.base ? band.top - band.base + 1 : 0, ours, others: marks.size - ours }
  }
  return {
    bands: {
      direct,
      local,
      instances,
      foreign,
      outranking: { count: before.length, below: low, rules: before.slice(0, 3).map((rule) => ({ pref: rule.pref, text: `${selectorOf(rule)} lookup ${rule.table}` })) }
    },
    occupancy: { direct: use(direct, ''), local: use(local, ''), instances: instances.map((band) => use(band, band.id)) }
  }
}

/** netifd's three per interface as one row, the way `collapse` does it. */
function collapsed(rules) {
  const out = []
  const at = new Map()
  for (const rule of rules) {
    if (rule.owner !== 'netifd') {
      out.push({ ...rule })
      continue
    }
    const seen = at.get(rule.id)
    if (seen === undefined) {
      at.set(rule.id, out.length)
      out.push({ ...rule, count: 1, prefs: [rule.pref] })
    } else {
      out[seen].count += 1
      out[seen].prefs.push(rule.pref)
    }
  }
  return out
}

function row(rule) {
  const one = { pref: rule.pref, cidr: rule.cidr, dst: rule.dst, table: rule.table, action: rule.action, selector: rule.count > 1 ? `${rule.count} rules for ${rule.id}` : selectorOf(rule), owner: rule.owner, id: rule.id, instance: rule.instance }
  if (rule.count > 1) Object.assign(one, { count: rule.count, prefs: rule.prefs })
  return one
}

function tablesOf(state, rules) {
  const numbers = [...new Set(rules.filter((rule) => rule.table > 0 && rule.action === 1).map((rule) => rule.table))].sort((a, b) => a - b)
  if (!numbers.includes(254)) numbers.push(254)
  const catchAll = new Set(state.configured.map((one) => one.catchAllTable))
  const byTable = new Map()
  for (const rule of rules) if (rule.wan && !byTable.has(rule.table)) byTable.set(rule.table, rule.wan)
  return numbers
    .sort((a, b) => a - b)
    .map((table) => {
      if (table === 254) return { table, wan: '', role: 'main', hasDefault: true, device: 'eth0', gateway: '203.0.113.1', unreachable: false }
      if (catchAll.has(table)) return { table, wan: '', role: 'catch-all', hasDefault: false, device: '', gateway: '', unreachable: true }
      if (table === 900 || table === 253 || table === 255) return { table, wan: '', role: '', hasDefault: false, device: '', gateway: '', unreachable: false }
      const wan = byTable.get(table) ?? ''
      return { table, wan, role: wan ? 'wan' : '', hasDefault: Boolean(wan), device: wan ? `pppoe-${wan}` : '', gateway: '', unreachable: false }
    })
}

const FILTER_FIELDS = ['owner', 'id', 'instance', 'cidr', 'dst', 'table', 'pref']
const SORT_KEYS = ['pref', 'table', 'owner', 'id']

function rules(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const all = ruleTable(state, scenario)
  const shown = args.collapse === false ? all.map((rule) => ({ ...rule })) : collapsed(all)
  const asked = ['offset', 'limit', 'filter', 'sort'].some((key) => key in args)
  const filter = typeof args.filter === 'string' ? args.filter.toLowerCase() : ''
  const kept = filter ? shown.filter((rule) => FILTER_FIELDS.some((key) => String(rule[key] ?? '').toLowerCase().includes(filter))) : shown
  const sort = typeof args.sort === 'string' ? args.sort : ''
  const key = sort.replace(/^-/, '')
  const honoured = SORT_KEYS.includes(key) ? sort : ''
  const sorted = honoured
    ? [...kept].sort((a, b) => {
        const x = a[key]
        const y = b[key]
        const order = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y))
        return sort.startsWith('-') ? -order : order
      })
    : kept
  // R14: the page ceiling came down to 500 at the 3.0.0 cut-over, and the
  // default with it. A mock that still clamped at 5000/2000 would accept a
  // request a real router refuses to answer at that size.
  const limit = Number.isInteger(args.limit) && args.limit > 0 ? Math.min(args.limit, 500) : 500
  const offset = Number.isInteger(args.offset) && args.offset > 0 ? args.offset : 0
  const page = args.bands_only === true ? [] : sorted.slice(offset, offset + limit)
  const { bands, occupancy } = bandsOf(state, all)
  const reply = {
    ok: true,
    read: true,
    count: shown.length,
    raw: all.length,
    offset,
    capped: offset + page.length < kept.length,
    reasonsOmitted: false,
    limit,
    rules: page.map(row),
    bands,
    main: { device: 'eth0', gateway: '203.0.113.1' },
    // O120: the routing-table panel travels ONLY when it is asked for.
    // Without this the mock hands back the full list on every page, which is
    // precisely what let a dead cache in `rulesSource.ts` hide until T85: on
    // a real router page two answers the main table alone.
    tables: args.bands_only === true
      ? []
      : args.tables === true
        ? tablesOf(state, all)
        : tablesOf(state, all).filter((one) => one.table === 254)
  }
  if (!asked) return reply
  const owners = OWNERS.map((owner) => ({ owner, rules: all.filter((rule) => rule.owner === owner).length }))
  return { ...reply, filteredCount: kept.length, sort: honoured, owners, occupancy }
}

/** One sentence per owner, the kind `bm.wanbind.model.monitor_reasons` writes. */
function reasonFor(rule, state) {
  const table = rule.table
  switch (rule.owner) {
    case 'client':
      return `${rule.cidr.replace('/32', '')} is a client instance ${rule.instance} has seated on ${rule.wan}: this rule sends every packet from it to table ${table}, ${rule.wan}'s own, before the router's main table is read.`
    case 'manual':
      return `The one-to-one binding ${rule.id} holds ${rule.cidr.replace('/32', '')} to ${rule.wan}: every packet from it is looked up in table ${table}, ${rule.wan}'s own.`
    case 'catch-all':
      return `The fail-closed catch-all of instance ${rule.instance}: an address in ${rule.cidr} that no rule above has claimed is looked up in table ${table}, whose only route is unreachable - it is stopped here rather than leaving by the router's own connection.`
    case 'local':
      return `A LAN-local escape: packets to ${rule.dst} are looked up in the main table before any binding rule, so a bound device still reaches the devices beside it.`
    case 'netifd':
      return `netifd writes this rule for ${rule.id}, which routes in table ${table} of its own. It is the router routing itself; nothing here decides anything about it.`
    case 'kernel':
      return `One of the kernel's own three rules - table ${table === 255 ? 'local' : table === 254 ? 'main' : 'default'}.`
    case 'hold':
      return `Nothing on this router claims this rule, but table ${table} is where instance ${state.configured[0]?.id ?? ''} parks addresses: something else is writing into this package's tables.`
    default:
      return `Nothing on this router claims this rule. It is read at priority ${rule.pref}, before every rule this package writes, and ${rule.cidr ? `it covers ${rule.cidr}` : 'it covers every address'} - so it can take traffic from a bound client.`
  }
}

function ruleExplain(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const all = ruleTable(state, scenario)
  const found = all.find(
    (rule) => rule.pref === args.pref && rule.table === args.table && (!args.cidr || rule.cidr === args.cidr) && (!args.dst || rule.dst === args.dst)
  )
  if (!found) return { ok: true, read: true, found: false, rule: null }
  return { ok: true, read: true, found: true, rule: { ...row(found), reason: reasonFor(found, state) } }
}

/** What this package means to have written: its own rules, whether or not they are on the router. */
function meant(state, scenario) {
  const was = state.flushed
  state.flushed = false
  const all = ruleTable(state, scenario)
  state.flushed = was
  return all.filter((rule) => OURS.has(rule.owner))
}

const mismatch = (rule) => ({ pref: rule.pref, cidr: rule.cidr, dst: rule.dst, table: rule.table, id: rule.id, source: rule.instance || (rule.owner === 'manual' ? 'manual' : rule.owner) })

function verify(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const instance = typeof args.instance === 'string' ? args.instance : ''
  const wanted = meant(state, scenario).filter((rule) => !instance || rule.instance === instance)
  const present = state.flushed ? [] : wanted
  const missing = wanted.filter((rule) => !present.includes(rule))
  const extra = ruleTable(state, scenario).filter((rule) => rule.owner === 'foreign' && rule.pref >= 20000 && rule.pref < 30000)
  return { ok: true, read: true, checked: wanted.length, present: present.length, missing: missing.map(mismatch), extra: extra.map((rule) => ({ ...mismatch(rule), id: '', source: '' })) }
}

function reconcile(args, { store, scenario, now }) {
  const state = wanbindState(store, scenario)
  state.flushed = false
  const running = state.configured.filter((one) => one.enabled && state.enabled)
  return {
    ok: true,
    pending: false,
    due: 0,
    folded: 0,
    passes: running.map((one) => ({ instance: one.id, at: sec(now()), ms: 38, seated: (state.seated[one.id] ?? []).length })),
    core: { passes: 119, lastPassAt: sec(now()), lastPassMs: 41 }
  }
}

function flush(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const all = ruleTable(state, scenario)
  const taken = all.filter((rule) => OURS.has(rule.owner) || rule.owner === 'hold')
  const manual = taken.filter((rule) => rule.owner === 'manual').length
  state.flushed = true
  return { ok: true, removed: taken.length, bindings: manual, forwardings: manual }
}

export const monitorAnswers = {
  'bm.wanbind rules': rules,
  'bm.wanbind rule_explain': ruleExplain,
  'bm.wanbind verify': verify,
  'bm.wanbind reconcile': reconcile,
  'bm.wanbind flush': flush,
  'bm.wanbind settings_get': settingsGet,
  'bm.wanbind settings_set': settingsSet
}
