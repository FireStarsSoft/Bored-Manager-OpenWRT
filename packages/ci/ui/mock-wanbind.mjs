// mock-wanbind.mjs - the mock router's bm.wanbind answers for the binding pages
// (T79), over the router's own `store`: instances and hand-placed bindings a
// page adds, edits and deletes are what the next read answers, and pin, move,
// hold and let-back-in move the clients they name. The WANs are the PPPoE
// sessions of mock-pppoe.mjs (`fpt101`-`fpt132`, `vnpt201`-`vnpt216`, all on
// eth1). Scenario `5000`: one instance seating five thousand clients on five
// thousand sessions - a bindings page is one page of 500 - and a router past
// the dump ceiling whose audit has read 3,500 of its 5,000 interfaces, so the
// pages' `auditing` notice has something to say. The daemon's own settings
// live here too (T80), for `info`, `bindings` and mock-wanbind-monitor.mjs.

import { armGuard } from './mock-guard.mjs'

const BOOT = Date.now() - 3_600_000
const sec = (ms) => Math.floor(ms / 1000)

const LANS = [
  { name: 'lan', cidr: '192.168.1.0/24', device: 'br-lan', zone: 'lan', evidence: ['it carries 192.168.1.1/24', 'dnsmasq serves it'] },
  { name: 'guest', cidr: '192.168.20.0/24', device: 'br-guest', zone: 'guest', evidence: ['it carries 192.168.20.1/24', 'dnsmasq serves it'] }
]

function config(id, name, lan, carrier, from, to, clientsPerWan, enabled, slot) {
  return {
    id,
    name,
    enabled,
    lan,
    carrier,
    sticky: true,
    remap: true,
    clientsPerWan,
    rangeFrom: from,
    rangeTo: to,
    rulePrefBase: 20000 + slot * 1000,
    catchAllPref: 20000 + slot * 1000 + 999,
    catchAllTable: 3000 + slot,
    wanWarnUptime: 5,
    wanErrorGrace: 20,
    releaseGrace: 120,
    reason: null,
    usable: true
  }
}

const hex = (n) => n.toString(16).padStart(2, '0')
/** A client's MAC, one per n below 65536: 02:42:c0:a8 and n in the last two bytes. */
const mac = (n) => `02:42:c0:a8:${hex(n >> 8)}:${hex(n & 255)}`

/** The WANs: fpt101-fpt132 and vnpt201-vnpt216, or pool1-pool10 x 500 in scenario 5000 (mock-pppoe.mjs's sessions). */
function wanNames(scenario) {
  if (scenario === '5000') return Array.from({ length: 5000 }, (_, i) => `pool${Math.floor(i / 500) + 1}${101 + i}`)
  return [...Array.from({ length: 32 }, (_, i) => `fpt${101 + i}`), ...Array.from({ length: 16 }, (_, i) => `vnpt${201 + i}`)]
}

export function wanbindState(store, scenario) {
  if (!store.wanbind) {
    const big = scenario === '5000'
    const wans = wanNames(scenario)
    const seatedCount = big ? 5000 : 40
    const seated = Array.from({ length: seatedCount }, (_, i) => ({ mac: mac(i + 1), ip: `192.168.${1 + Math.floor((i + 100) / 250)}.${((i + 100) % 250) + 2}`, host: i % 3 ? `client-${i + 1}` : '', wan: wans[i], since: sec(BOOT) + i }))
    store.wanbind = {
      enabled: true,
      configured: [config('home', 'Home LAN', 'lan', 'eth1', '', '', 1, true, 0), config('guest', 'Guests', 'guest', 'eth2', '192.168.20.100', '192.168.20.199', 0, false, 1)],
      seated: { home: seated },
      queued: {
        home: big
          ? []
          : [0, 1, 2].map((i) => ({ mac: mac(900 + i), ip: `192.168.1.${200 + i}`, host: `waiting-${i + 1}`, order: i + 1, since: sec(BOOT) + 3000 + i * 60, why: 'queued', reason: 'every WAN of the pool is taken' }))
      },
      held: { home: big ? [] : [{ mac: mac(950), ip: '192.168.1.250', host: 'tv-lounge' }] },
      manual: big
        ? []
        : [
            { id: 'printer', name: 'Office printer', ip: '192.168.1.20', mac: '', wan: 'vnpt215', lan: 'lan', whenDown: 'hold', enabled: true, pref: 19000, table: 1215, state: 'bound' },
            { id: 'nas', name: '', ip: '', mac: 'aa:bb:cc:00:00:02', wan: 'vnpt216', lan: 'lan', whenDown: 'fallback', enabled: true, pref: 19001, table: 1216, state: 'fallback' },
            { id: 'laptop', name: 'Work laptop', ip: '192.168.1.50', mac: '', wan: 'fpt132', lan: 'lan', whenDown: 'hold', enabled: false, pref: 19002, table: 1132, state: 'disabled' }
          ],
      events: {
        home: big
          ? []
          : Array.from({ length: 12 }, (_, i) => ({ at: sec(BOOT) + 600 + i * 240, kind: ['bound', 'moved', 'released', 'held'][i % 4], mac: mac(i + 1), ip: `192.168.1.${102 + i}`, wan: wans[i], from: i % 4 === 1 ? wans[i + 20] : '' }))
      },
      wans,
      audit: big ? { done: 3500, total: 5000, sweep: 0 } : null
    }
    if (big) {
      // Five thousand clients need five thousand priorities: the first instance
      // gets the daemon's whole default range and the second is moved past it.
      const [home, guest] = store.wanbind.configured
      home.catchAllPref = 30000
      guest.rulePrefBase = 31000
      guest.catchAllPref = 31999
    }
  }
  return store.wanbind
}

export const DIRECT_SPAN = 1000
export const LOCAL_SPAN = 64

/** The daemon's settings, its shipped defaults at first (`bm.model.bands`, `ctl/settings.uc`), kept in the router's own store. */
export function settingsOf(state) {
  if (!state.settings) {
    state.settings = {
      interval: 30,
      direct_pref_base: 19000,
      rule_pref_base: 20000,
      catch_all_pref_base: 30000,
      catch_all_table: 253,
      wan_table_base: 9000,
      wan_warn_uptime: 5,
      wan_error_grace: 20,
      release_grace: 120,
      lan_local: true,
      local_pref_base: 18000
    }
  }
  return state.settings
}

/** `settings_get`'s answer (and `info.settings`): the numbers, `enabled` from the instance switch, and the two bands worked out. */
export function settingsReply(state) {
  const s = settingsOf(state)
  return {
    enabled: state.enabled,
    interval: s.interval,
    direct_pref_base: s.direct_pref_base,
    rule_pref_base: s.rule_pref_base,
    catch_all_pref_base: s.catch_all_pref_base,
    catch_all_table: s.catch_all_table,
    wan_table_base: s.wan_table_base,
    wan_warn_uptime: s.wan_warn_uptime,
    wan_error_grace: s.wan_error_grace,
    release_grace: s.release_grace,
    band: { base: s.direct_pref_base, span: DIRECT_SPAN, top: s.direct_pref_base + DIRECT_SPAN - 1, reason: null, usable: true, fallbackReason: null },
    lan_local: s.lan_local,
    local_pref_base: s.local_pref_base,
    local: { enabled: s.lan_local, base: s.local_pref_base, span: LOCAL_SPAN, top: s.local_pref_base + LOCAL_SPAN - 1, reason: null, usable: true }
  }
}

// ------------------------------------------------------------------ reads

function windowOf(rows, args, filterFields, sortKeys, defaultLimit, max) {
  const asked = ['offset', 'limit', 'filter', 'sort'].some((key) => key in args)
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
  const limit = Number.isInteger(args.limit) && args.limit > 0 ? Math.min(args.limit, max) : defaultLimit
  const offset = Number.isInteger(args.offset) && args.offset > 0 ? args.offset : 0
  const page = sorted.slice(offset, offset + limit)
  return { asked, rows: page, total: rows.length, filtered: kept.length, offset, limit, sort: honoured, capped: offset + page.length < kept.length }
}

function readFields(state) {
  return state.audit ? { read: false, auditing: { ...state.audit } } : { read: true, auditing: null }
}

function wanRow(state, name, index) {
  const home = state.configured.find((one) => one.id === 'home')
  const holder = (state.seated.home ?? []).find((one) => one.wan === name)
  const manual = state.manual.filter((one) => one.wan === name)
  const up = index % 11 !== 7
  const bound = Boolean(holder) || manual.some((one) => one.enabled)
  return {
    name,
    proto: 'pppoe',
    device: `pppoe-${name}`,
    l3Device: `pppoe-${name}`,
    carrier: 'eth1',
    up,
    pending: !up && index % 2 === 0,
    uptime: up ? 600 + index : 0,
    errorCode: up ? '' : index % 2 ? 'AUTH_FAILED' : '',
    ipv4: up ? { addr: `100.70.${Math.floor(index / 250)}.${(index % 250) + 1}`, mask: 32 } : null,
    table: 1000 + index + 1,
    zone: 'bmwanpool',
    role: 'uplink',
    evidence: ['it is a PPPoE session', 'its zone masquerades'],
    instance: home?.enabled && home.carrier === 'eth1' ? 'home' : '',
    holders: holder ? [holder.mac] : [],
    pool: name.replace(/\d+$/, ''),
    bindings: manual.map((one) => ({ id: one.id, name: one.name, label: one.ip || one.mac, enabled: one.enabled, usable: true, state: one.state })),
    state: !up ? (index % 2 ? 'error' : 'dialing') : bound ? 'bound' : 'available'
  }
}

function lanRows() {
  return LANS.map((one) => ({ name: one.name, role: 'lan', cidr: one.cidr, device: one.device, zone: one.zone, zoneMasquerades: false, lanEvidence: one.evidence, uplinkEvidence: [] }))
}

function wans(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const rows = [
    ...state.wans.map((name, i) => wanRow(state, name, i)),
    ...LANS.map((one) => ({
      name: one.name,
      proto: 'static',
      device: one.device,
      l3Device: one.device,
      carrier: one.device,
      up: true,
      pending: false,
      uptime: 3600,
      errorCode: '',
      ipv4: { addr: one.cidr.replace('.0/24', '.1'), mask: 24 },
      table: 0,
      zone: one.zone,
      role: 'lan',
      evidence: one.evidence,
      instance: '',
      holders: [],
      pool: '',
      bindings: [],
      state: 'available'
    }))
  ]
  const carriers = [
    { device: 'eth1', up: true, wans: state.wans.slice(0, 200) },
    { device: 'eth2', up: false, wans: [] }
  ]
  const got = windowOf(rows, args, ['name', 'proto', 'device', 'carrier', 'zone', 'role', 'instance', 'pool', 'state'], ['name', 'state', 'table', 'instance'], rows.length, 5000)
  if (!got.asked) return { ok: true, reason: '', wans: rows, carriers }
  return { ok: true, reason: '', wans: got.rows, carriers, total: got.total, filteredCount: got.filtered, offset: got.offset, limit: got.limit, capped: got.capped, sort: got.sort, ...readFields(state) }
}

function layout(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const rows = [
    ...lanRows(),
    ...state.wans.slice(0, 200).map((name) => ({ name, role: 'uplink', cidr: '', device: `pppoe-${name}`, zone: 'bmwanpool', zoneMasquerades: true, lanEvidence: [], uplinkEvidence: ['it is a PPPoE session', 'its zone masquerades'] }))
  ]
  const got = windowOf(rows, args, ['name', 'role', 'cidr', 'device', 'zone'], ['name', 'role', 'device'], rows.length, 5000)
  if (!got.asked) return { ok: true, interfaces: rows, stated: true }
  return { ok: true, interfaces: got.rows, stated: true, total: got.total, filteredCount: got.filtered, offset: got.offset, limit: got.limit, capped: got.capped, sort: got.sort, ...readFields(state) }
}

function manualBinding(one) {
  return {
    id: one.id,
    name: one.name || one.id,
    enabled: one.enabled,
    usable: true,
    source: 'manual',
    targetKind: one.mac ? 'mac' : 'ip',
    label: one.ip || one.mac,
    wan: one.wan,
    lan: one.lan,
    lanCidr: '192.168.1.0/24',
    lanZone: 'lan',
    wanZone: 'bmwanpool',
    whenDown: one.whenDown,
    pref: one.pref,
    table: one.table,
    stampedTable: one.table,
    wanTable: one.table,
    state: one.state,
    ip: one.ip,
    since: sec(BOOT) + 60,
    reason: one.state === 'fallback' ? `${one.wan} is down, so it leaves by the router's own connection` : '',
    shadowedBy: '',
    forwarding: 'ok',
    needsForwarding: false,
    needsTable: false,
    evidence: '',
    verified: true,
    mac: one.mac || undefined,
    lanInferred: false
  }
}

function seatedBinding(instance, one, index) {
  return {
    id: `${instance}:${one.mac}`,
    name: one.host || one.mac,
    enabled: true,
    usable: true,
    source: instance,
    targetKind: 'mac',
    label: one.mac,
    wan: one.wan,
    lan: 'lan',
    lanCidr: '192.168.1.0/24',
    lanZone: 'lan',
    wanZone: 'bmwanpool',
    whenDown: 'hold',
    pref: 20000 + index,
    table: 1000 + index + 1,
    stampedTable: 1000 + index + 1,
    wanTable: 1000 + index + 1,
    state: 'bound',
    ip: one.ip,
    since: one.since,
    reason: '',
    shadowedBy: '',
    forwarding: 'ok',
    needsForwarding: false,
    needsTable: false,
    evidence: '',
    verified: true,
    instance,
    mac: one.mac,
    host: one.host
  }
}

function allBindings(state) {
  const rows = state.manual.map(manualBinding)
  for (const [instance, list] of Object.entries(state.seated)) list.forEach((one, i) => rows.push(seatedBinding(instance, one, i)))
  // A key a record leaves undefined is not in it (the daemon never sends `mac: null`).
  return rows.map((row) => Object.fromEntries(Object.entries(row).filter(([, value]) => value !== undefined)))
}

function bindings(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const all = allBindings(state)
  const source = typeof args.source === 'string' ? args.source : ''
  const narrowed = source ? all.filter((row) => row.source === source) : all
  const byState = {}
  for (const row of all) byState[row.state] = (byState[row.state] ?? 0) + 1
  const around = {
    filtered: Boolean(source),
    counts: { manual: state.manual.length, derived: all.length - state.manual.length, byState },
    instances: state.configured.map((one) => ({ id: one.id, base: one.rulePrefBase, top: one.catchAllPref - 1, catchAllPref: one.catchAllPref, catchAllTable: one.catchAllTable, scope: [one.rangeFrom && one.rangeTo ? `${one.rangeFrom}-${one.rangeTo}` : one.lan] })),
    band: settingsReply(state).band,
    maintained: true
  }
  const got = windowOf(narrowed, args, ['id', 'name', 'label', 'ip', 'wan', 'lan', 'state', 'source'], ['id', 'wan', 'state', 'pref'], narrowed.length, 5000)
  if (!got.asked) return { bindings: narrowed, ...around }
  return { bindings: got.rows, ...around, total: got.total, filteredCount: got.filtered, offset: got.offset, limit: got.limit, capped: got.capped, sort: got.sort }
}

function waitingRows(state, instance) {
  const rows = []
  for (const [id, list] of Object.entries(state.held)) if (!instance || id === instance) for (const one of list) rows.push({ instance: id, mac: one.mac, ip: one.ip, host: one.host, order: 0, since: 0, held: true, why: 'held', reason: 'held out of the pool by hand' })
  for (const [id, list] of Object.entries(state.queued)) if (!instance || id === instance) for (const one of list) rows.push({ instance: id, ...one, held: false })
  return rows.sort((a, b) => a.order - b.order)
}

function waiting(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const instance = typeof args.instance === 'string' ? args.instance : ''
  const rows = waitingRows(state, instance)
  const counts = { queued: rows.filter((row) => !row.held).length, held: rows.filter((row) => row.held).length, reserved: 0 }
  const got = windowOf(rows, args, ['instance', 'mac', 'ip', 'host', 'why'], ['instance', 'mac', 'ip', 'since'], 500, 2000)
  if (!got.asked) return { waiting: got.rows, total: rows.length, counts, limit: got.limit, offset: got.offset, capped: got.capped }
  return { waiting: got.rows, counts, total: got.total, filteredCount: got.filtered, offset: got.offset, limit: got.limit, capped: got.capped, sort: got.sort }
}

function events(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const instance = typeof args.instance === 'string' ? args.instance : ''
  const ring = state.events[instance] ?? []
  const limit = Number.isInteger(args.limit) && args.limit > 0 ? Math.min(args.limit, 200) : 50
  const offset = Number.isInteger(args.offset) && args.offset > 0 ? args.offset : 0
  const newest = [...ring].reverse()
  const rows = newest.slice(offset, offset + limit)
  return { ok: true, instance, events: rows, total: ring.length, offset, limit, capped: offset + rows.length < ring.length }
}

function info(_args, { now, store, scenario }) {
  const state = wanbindState(store, scenario)
  // Switched off in the settings, no instance runs (the daemon took their rules off first).
  const running = state.enabled ? state.configured.filter((one) => one.enabled && one.usable) : []
  const manual = state.manual
  const count = (word) => manual.filter((one) => one.state === word).length
  return {
    name: 'bm-wanbind',
    release: '2.6.0',
    apiVersion: 4,
    enabled: state.enabled,
    bindingsMaintained: true,
    interval: settingsOf(state).interval,
    started: sec(BOOT),
    uptime: sec(now() - BOOT),
    instances: running.map((one) => {
      const seated = state.seated[one.id] ?? []
      const queued = state.queued[one.id] ?? []
      const held = state.held[one.id] ?? []
      const seats = one.clientsPerWan === 0 ? -1 : state.wans.length * one.clientsPerWan
      return {
        id: one.id,
        lan: one.lan,
        carrier: one.carrier,
        enabled: true,
        ready: !state.audit,
        lanCidr: '192.168.1.0/24',
        sticky: one.sticky,
        remap: one.remap,
        bound: seated.length,
        clientsPerWan: one.clientsPerWan,
        seats,
        carrying: seated.length,
        range: one.rangeFrom && one.rangeTo ? { from: one.rangeFrom, to: one.rangeTo } : null,
        cidrs: ['192.168.1.0/24'],
        waiting: queued.length,
        held: held.length,
        free: Math.max(0, state.wans.length - seated.length - manual.length - 4),
        devices: seated.length + queued.length + held.length,
        lastPassAt: sec(now()) - 7,
        lastPassMs: 38,
        reason: state.audit ? `the WAN facts have not been read whole yet - the audit is at ${state.audit.done} of ${state.audit.total} interface(s) - so nothing was changed` : ''
      }
    }),
    settings: settingsReply(state),
    configured: state.configured.map((one) => ({ ...one })),
    core: {
      ready: !state.audit,
      reason: '',
      bindings: manual.length,
      bound: count('bound'),
      held: count('held'),
      fallback: count('fallback'),
      stranded: 0,
      shadowed: 0,
      waiting: 0,
      disabled: count('disabled'),
      refused: 0,
      holdTable: 0,
      holdReason: null,
      holdShared: false,
      passes: 118,
      written: 24,
      removed: 2,
      unverified: 0,
      lastUnverified: [],
      events: 36,
      lastPassAt: sec(now()) - 12,
      lastPassMs: 41
    },
    netlink: { written: 1_806, verified: 1_806, unverified: 0, removed: 12, lastUnverified: [] },
    read: !state.audit,
    complete: !state.audit,
    auditing: state.audit ? { ...state.audit } : null
  }
}

// ------------------------------------------------------ check and write

const NAME = /^[A-Za-z0-9_]{1,32}$/
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i
const finding = (level, label, detail = '') => ({ level, label, detail })

function guardOf(args, store, now, reason) {
  if (args.guard !== 'arm') return undefined
  armGuard(store, { now: now(), seconds: 300, snapshot: `${sec(now())}-guard-wanbind`, reason })
  return { armed: true, snapshot: store.guard.snapshot, deadline: sec(store.guard.deadline) }
}

function instanceFindings(state, args, editing) {
  const out = []
  const id = String(args.id ?? '')
  if (!NAME.test(id)) out.push(finding('error', 'id', `"${id}" has to be letters, digits and underscores, 32 at most`))
  if (!editing && state.configured.some((one) => one.id === id)) out.push(finding('error', 'id', `an instance called ${id} already exists - edit it instead`))
  if ('lan' in args && !LANS.some((one) => one.name === args.lan)) out.push(finding('error', 'lan', `${String(args.lan)} is not an interface this router reads as a LAN`))
  if (!editing && !args.carrier) out.push(finding('error', 'carrier', 'name the carrier device the WAN pool sits on'))
  if ('clients_per_wan' in args && (!Number.isInteger(args.clients_per_wan) || args.clients_per_wan < 0 || args.clients_per_wan > 4096)) out.push(finding('error', 'clients_per_wan', 'has to be 0 to 4096'))
  const from = String(args.range_from ?? '')
  const to = String(args.range_to ?? '')
  if (Boolean(from) !== Boolean(to)) out.push(finding('error', 'range', 'both ends of a range, or neither'))
  else if (from && (!IPV4.test(from) || !IPV4.test(to))) out.push(finding('error', 'range', 'both ends have to be IPv4 addresses inside the LAN'))
  if (!out.length) out.push(finding('pass', 'The instance can be written', ''))
  return out
}

function movesOf(before, args) {
  if (!before) return []
  const moves = []
  const pairs = [
    ['carrier', before.carrier, args.carrier],
    ['lan', before.lan, args.lan],
    ['range_from', before.rangeFrom, args.range_from],
    ['range_to', before.rangeTo, args.range_to],
    ['rule_pref_base', String(before.rulePrefBase), args.rule_pref_base === undefined ? undefined : String(args.rule_pref_base)]
  ]
  for (const [field, from, to] of pairs) if (to !== undefined && String(to) !== String(from)) moves.push({ field, from: String(from ?? ''), to: String(to) })
  return moves
}

function instanceCheck(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const before = state.configured.find((one) => one.id === args.id) ?? null
  const found = instanceFindings(state, args, Boolean(before))
  const ok = !found.some((one) => one.level === 'error')
  const slot = before ? before.catchAllTable - 3000 : state.configured.length
  return {
    ok,
    findings: found,
    allocated: before ? null : { rule_pref_base: 20000 + slot * 1000, catch_all_pref: 20000 + slot * 1000 + 999, catch_all_table: 3000 + slot, slot },
    effective: {},
    scope: { lanCidr: '192.168.1.0/24', cidrs: ['192.168.1.0/24'] },
    pool: state.wans.slice(0, 50),
    moves: ok ? movesOf(before, args) : []
  }
}

function instanceSet(args, context) {
  const { store, scenario, now } = context
  const state = wanbindState(store, scenario)
  const checked = instanceCheck(args, context)
  if (!checked.ok) return { ok: false, reason: 'the instance did not pass validation', findings: checked.findings }
  let one = state.configured.find((x) => x.id === args.id)
  if (!one) {
    const slot = state.configured.length
    one = config(String(args.id), '', String(args.lan ?? ''), String(args.carrier ?? ''), '', '', 1, true, slot)
    state.configured.push(one)
  }
  const map = { name: 'name', enabled: 'enabled', lan: 'lan', carrier: 'carrier', sticky: 'sticky', remap: 'remap', clients_per_wan: 'clientsPerWan', range_from: 'rangeFrom', range_to: 'rangeTo', rule_pref_base: 'rulePrefBase', catch_all_pref: 'catchAllPref', catch_all_table: 'catchAllTable', wan_warn_uptime: 'wanWarnUptime', wan_error_grace: 'wanErrorGrace', release_grace: 'releaseGrace' }
  for (const [key, field] of Object.entries(map)) if (key in args) one[field] = args[key]
  const guard = guardOf(args, store, now, `Instance ${one.id}`)
  return {
    ok: true,
    findings: checked.findings,
    instance: { ...one },
    flushed: checked.moves.length ? 12 : 0,
    prepared: { tables: [], forwardings: 1, catchAll: [`${one.catchAllPref}`], dhcp: null },
    pass: {},
    read: true,
    verified: 40,
    unverified: 0,
    ...(guard ? { guard } : {})
  }
}

function instanceDelete(args, { store, scenario, now }) {
  const state = wanbindState(store, scenario)
  const one = state.configured.find((x) => x.id === args.id)
  if (!one) return { ok: false, reason: `no instance called ${String(args.id)}` }
  state.configured = state.configured.filter((x) => x !== one)
  const removed = (state.seated[one.id] ?? []).length
  delete state.seated[one.id]
  delete state.queued[one.id]
  delete state.held[one.id]
  const guard = guardOf(args, store, now, `Instance ${one.id}`)
  return { ok: true, id: one.id, removed, forwardings: 1, instance: { ...one }, ...(guard ? { guard } : {}) }
}

function bindFindings(state, args) {
  const out = []
  const id = String(args.id ?? '')
  if (!NAME.test(id)) out.push(finding('error', 'id', `"${id}" has to be letters, digits and underscores, 32 at most`))
  const ip = typeof args.ip === 'string' ? args.ip : ''
  const macAddress = typeof args.mac === 'string' ? args.mac : ''
  if (ip && macAddress) out.push(finding('error', 'ip', 'an address or a device, not both'))
  else if (!ip && !macAddress) out.push(finding('error', 'ip', 'give it an address or a device to follow'))
  else if (ip && !IPV4.test(ip)) out.push(finding('error', 'ip', `${ip} is not an IPv4 address`))
  else if (macAddress && !MAC.test(macAddress)) out.push(finding('error', 'mac', `${macAddress} is not a MAC address`))
  const wan = String(args.wan ?? '')
  if (!wan) out.push(finding('error', 'wan', 'name the WAN this binding leaves through'))
  else if (LANS.some((one) => one.name === wan)) out.push(finding('error', 'wan', `${wan} is one of this router's own LANs, because it carries a LAN subnet and dnsmasq serves it`))
  else if (!state.wans.includes(wan)) out.push(finding('warning', 'wan', `${wan} is not up on this router yet; the binding waits for it`))
  if (!out.some((one) => one.level === 'error')) out.push(finding('pass', 'The binding can be written', ''))
  return out
}

function bindCheck(args, { store, scenario }) {
  const found = bindFindings(wanbindState(store, scenario), args)
  return { ok: !found.some((one) => one.level === 'error'), findings: found }
}

function bind(args, { store, scenario, now }) {
  const state = wanbindState(store, scenario)
  const found = bindFindings(state, args)
  if (found.some((one) => one.level === 'error')) return { ok: false, reason: 'the binding did not pass validation' }
  let one = state.manual.find((x) => x.id === args.id)
  if (!one) {
    one = { id: String(args.id), name: '', ip: '', mac: '', wan: '', lan: '', whenDown: 'hold', enabled: true, pref: settingsOf(state).direct_pref_base + state.manual.length, table: 1300 + state.manual.length, state: 'bound' }
    state.manual.push(one)
  }
  if ('name' in args) one.name = String(args.name)
  if ('ip' in args) {
    one.ip = String(args.ip)
    one.mac = ''
  }
  if ('mac' in args) {
    one.mac = String(args.mac)
    one.ip = ''
  }
  one.wan = String(args.wan)
  if ('lan' in args) one.lan = String(args.lan)
  if ('when_down' in args) one.whenDown = String(args.when_down)
  if ('enabled' in args) one.enabled = args.enabled === true
  if (Number.isInteger(args.pref)) one.pref = args.pref
  if (Number.isInteger(args.table)) one.table = args.table
  one.state = one.enabled ? 'bound' : 'disabled'
  const guard = guardOf(args, store, now, `Binding ${one.id}`)
  const [binding] = allBindings({ manual: [one], seated: {} })
  return { ok: true, binding, ...(guard ? { guard } : {}) }
}

function unbind(args, { store, scenario, now }) {
  const state = wanbindState(store, scenario)
  const one = state.manual.find((x) => x.id === args.id)
  if (!one) return { ok: false, reason: `no binding called ${String(args.id)}` }
  state.manual = state.manual.filter((x) => x !== one)
  const guard = guardOf(args, store, now, `Binding ${one.id}`)
  return { ok: true, id: one.id, removed: 1, swept: 0, ...(guard ? { guard } : {}) }
}

function instanceFor(state, args) {
  const named = typeof args.instance === 'string' && args.instance ? args.instance : ''
  const running = state.configured.filter((one) => one.enabled)
  if (named) return running.some((one) => one.id === named) ? named : null
  return running.length === 1 ? running[0].id : null
}

function pin(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const instance = instanceFor(state, args)
  if (!instance) return { ok: false, reason: 'name the instance: this router has more than one, or none by that name' }
  const seated = state.seated[instance] ?? []
  const client = seated.find((one) => one.mac === args.mac)
  if (!client) return { ok: false, reason: `${String(args.mac)} is not seated in ${instance}` }
  if (!state.wans.includes(args.wan)) return { ok: false, reason: `${String(args.wan)} is not in ${instance}'s pool` }
  const holder = seated.find((one) => one.wan === args.wan && one !== client)
  if (holder) {
    state.seated[instance] = seated.filter((one) => one !== holder)
    state.queued[instance] = [...(state.queued[instance] ?? []), { mac: holder.mac, ip: holder.ip, host: holder.host, order: (state.queued[instance] ?? []).length + 1, since: sec(Date.now()), why: 'queued', reason: 'every WAN of the pool is taken' }]
  }
  client.wan = args.wan
  return { ok: true, mac: client.mac, wan: client.wan, evicted: holder ? holder.mac : '' }
}

function reassign(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const instance = instanceFor(state, args)
  if (!instance) return { ok: false, reason: 'name the instance: this router has more than one, or none by that name' }
  const seated = state.seated[instance] ?? []
  const client = seated.find((one) => one.mac === args.mac)
  if (!client) return { ok: false, reason: `${String(args.mac)} is not seated in ${instance}` }
  const taken = new Set(seated.map((one) => one.wan))
  const next = state.wans.find((wan) => !taken.has(wan))
  if (!next) return { ok: false, reason: `no WAN of ${instance}'s pool is free` }
  const from = client.wan
  client.wan = next
  return { ok: true, mac: client.mac, from, wan: next }
}

function unassign(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const instance = instanceFor(state, args)
  if (!instance) return { ok: false, reason: 'name the instance: this router has more than one, or none by that name' }
  const seated = state.seated[instance] ?? []
  const client = seated.find((one) => one.mac === args.mac)
  if (!client) return { ok: false, reason: `${String(args.mac)} is not seated in ${instance}` }
  state.seated[instance] = seated.filter((one) => one !== client)
  state.held[instance] = [...(state.held[instance] ?? []), { mac: client.mac, ip: client.ip, host: client.host }]
  return { ok: true, mac: client.mac }
}

function release(args, { store, scenario }) {
  const state = wanbindState(store, scenario)
  const instance = instanceFor(state, args)
  if (!instance) return { ok: false, reason: 'name the instance: this router has more than one, or none by that name' }
  const held = state.held[instance] ?? []
  const client = held.find((one) => one.mac === args.mac)
  if (!client) return { ok: false, reason: `${String(args.mac)} is not held in ${instance}` }
  state.held[instance] = held.filter((one) => one !== client)
  const queue = state.queued[instance] ?? []
  state.queued[instance] = [...queue, { mac: client.mac, ip: client.ip, host: client.host, order: queue.length + 1, since: sec(Date.now()), why: 'queued', reason: 'every WAN of the pool is taken' }]
  return { ok: true, mac: client.mac, queued: true }
}

export const wanbindAnswers = {
  'bm.wanbind info': info,
  'bm.wanbind bindings': bindings,
  'bm.wanbind waiting': waiting,
  'bm.wanbind events': events,
  'bm.wanbind wans': wans,
  'bm.wanbind layout': layout,
  'bm.wanbind instance_check': instanceCheck,
  'bm.wanbind instance_set': instanceSet,
  'bm.wanbind instance_delete': instanceDelete,
  'bm.wanbind bind_check': bindCheck,
  'bm.wanbind bind': bind,
  'bm.wanbind unbind': unbind,
  'bm.wanbind pin': pin,
  'bm.wanbind reassign': reassign,
  'bm.wanbind unassign': unassign,
  'bm.wanbind release': release
}
