/**
 * The router's own `bm.agent`, faked in the `fakeWanbind` style.
 *
 * `bm.agent` is the one object every router with the agent installed answers
 * on, whether or not it also carries `bm-wanbind`/`bm-pppoe-pool` - so this is
 * what a test reaches for to prove the guard, the snapshot/config surface, the
 * scale tuner and the capacity report against something that validates its
 * own arguments, rather than a hand-typed `{code:0, stdout:'...'}` per call.
 *
 * Every call answers through the same `ubus -S call bm.agent <verb> '<json>'`
 * line `openwrt/main/agent/client.ts`'s `agentCall`/`objectCall` build, so
 * `answer()` reads exactly that shape - `tests/helpers/wanbind.ts`'s own
 * `WanbindDaemon` down to the method names (`state`, `calls`, `answer`, `on`,
 * `payloads`, `count`).
 */
import type { ModuleExecResult } from '@shared/modules'
import { contractApiVersion, methodNames, minimalReply, packageRelease, page, parseUbusCall, policyRefusal, type GuardBus } from './contract'

// ------------------------------------------------------------------- rows

/** One feature package the agent reports installed, `bm/agent.uc info()`. */
export interface AgentFeatureRow {
  name: string
  version: string
  apiVersion: number
  provides: string[]
}

/** One row of `bm.agent devices`, `ctl/metrics.uc devices()`. */
export interface AgentDeviceRow {
  host: string
  mac: string
  ip: string
  lan: string
  wan: string
  state: string
  expires: number
}

/**
 * One row of `bm.agent interfaces`, `ctl/metrics.uc interfaces()`.
 *
 * `mainDevice` is optional here though the contract carries it as a plain
 * `string` (contractRev 9): a fixture that leaves it out is standing in for
 * an agent from before that revision, which every 2.6.0 build predates, and
 * `service/model.ts` reads it defensively for exactly that reason.
 */
export interface AgentInterfaceRow {
  name: string
  proto: string
  device: string
  mainDevice?: string
  up: boolean
  pending: boolean
  errorCode: string
  table: number
  l3Device: string
  ipv4: string
  uptimeSec: number
  rxRate: number
  txRate: number
}

/** What `guard_status`/`guard_arm`/`guard_confirm`/`guard_cancel` agree on. */
export interface AgentGuardState {
  armed: boolean
  snapshot: string
  reason: string
  armedAt: number
  deadline: number
  remaining: number
}

const UNARMED: AgentGuardState = { armed: false, snapshot: '', reason: '', armedAt: 0, deadline: 0, remaining: 0 }

/** What the router holds right now, the way `bm/agent/ctl/tune.uc` reads it. */
export interface AgentTuneValues {
  conntrack_max: number | null
  gc_thresh1: number | null
  gc_thresh2: number | null
  gc_thresh3: number | null
  conntrack_count: number | null
  flow_offload: boolean | null
}

const DEFAULT_TUNE: AgentTuneValues = {
  conntrack_max: 65_536,
  gc_thresh1: 4_096,
  gc_thresh2: 8_192,
  gc_thresh3: 8_192,
  conntrack_count: 900,
  flow_offload: false
}

/** A router at 400 sessions, one thing wrong, one to raise - shaped like `agent/capacity.ts`'s `RawCapacity`. */
function defaultCapacity(): Record<string, unknown> {
  return {
    ok: true,
    at: 1_900_000_000,
    estimate: true,
    hardware: { memTotalKb: 524_288, memAvailableKb: 300_000, cpus: 2, nicsKnown: true },
    software: { release: '25.12.5', packages: { agent: '2.4.0' }, fw4: true, flowOffload: false },
    load: { configured: { members: 0, instances: 0, bindings: 0 }, live: {}, answered: {} },
    needed: {},
    requirements: [],
    issues: [],
    tiers: {},
    ceiling: { sessions: null, bindings: null, limitedBy: {}, dimensions: {}, basis: {} },
    stability: { level: 'ok', reason: '' },
    constants: []
  }
}

// -------------------------------------------------------------- readiness

/**
 * The router's own card shapes, as `bm/agent/model/readiness.uc` carries
 * them - deliberately not the module's own `probe/checks.ts` `CARDS`: the two
 * agree on five of six, and the sixth is `update` here (self-update
 * readiness) against `agent` on the module's side (what the module has to say
 * about the agent it found). `capabilitiesFromAgent` reads this list verbatim
 * and appends its own card beside it.
 */
const READINESS_CARDS = [
  { key: 'core', title: 'Core', okNote: 'This is an OpenWRT router and every required tool answered.' },
  { key: 'firewall', title: 'Firewall and routing', okNote: 'nftables masquerading and policy routing are both available.' },
  { key: 'pppoe', title: 'PPPoE dialing', okNote: 'The router can dial PPPoE sessions.' },
  { key: 'extras', title: 'Extras', okNote: 'Device discovery and router logs are available.' },
  { key: 'install', title: 'Install readiness', okNote: 'Missing packages can be installed from here.' },
  { key: 'update', title: 'Updates', okNote: 'A release fetched over the network can be verified here.' }
]

/** Every row `bm/agent/model/readiness.uc verdict()` writes, all passing. */
function healthyRows(): Array<Record<string, unknown>> {
  const ok = (card: string, key: string, title: string, detail: string): Record<string, unknown> => ({
    card,
    key,
    title,
    status: 'ok',
    detail,
    group: ''
  })
  return [
    ok('core', 'openwrt', 'OpenWRT firmware', '25.12.5 - Test Router'),
    ok('core', 'ubus', 'ubus system bus', 'Present'),
    ok('core', 'uci', 'uci configuration', 'Present'),
    ok('core', 'ip', 'iproute2 (ip)', 'Present'),
    ok('core', 'netifd', 'netifd', 'Present'),
    ok('core', 'netifdrun', 'netifd running', 'Running'),
    ok('firewall', 'fw4', 'Firewall4 (fw4 + nft)', 'Present, with its ruleset loaded'),
    ok(
      'firewall',
      'policyrouting',
      'Policy routing (numeric tables)',
      'The kernel answered a numeric routing table, so WAN binding can steer by table.'
    ),
    ok(
      'firewall',
      'conflict',
      'Competing policy rules',
      'Nothing else is steering by policy rule in the bands this router uses.'
    ),
    ok('pppoe', 'pppoe', 'PPPoE dialing stack', 'pppd, the rp-pppoe plugin and kernel support are all present.'),
    ok('pppoe', 'macvlan', 'macvlan (per-slot MACs on one carrier)', 'Present.'),
    ok('extras', 'dnsmasq', 'DHCP leases (dnsmasq)', 'Present and running'),
    ok('extras', 'logread', 'logread', 'Present'),
    ok('install', 'pkgmgr', 'Package manager (apk)', 'apk is available'),
    ok('install', 'root', 'Root access', 'Running as root'),
    ok('install', 'space', 'Free space', '4096 MB free on the overlay'),
    ok('update', 'signing', 'Release signing (usign + key)', 'A release manifest fetched over the network can be verified here.'),
    ok('update', 'cabundle', 'HTTPS trust (ca-bundle)', 'HTTPS certificates can be verified, so release downloads can run.')
  ]
}

/** `bm.agent readiness`'s `facts`, for a router with nothing wrong at all. */
function healthyFacts(): Record<string, unknown> {
  return {
    isOpenwrt: true,
    release: '25.12.5',
    board: 'Test Router',
    tools: ['ubus', 'uci', 'ip', 'netifd', 'fw4', 'nft', 'logread', 'pppd', 'dnsmasq', 'apk'],
    services: { netifd: 'running', dnsmasq: 'running', fw4: 'running' },
    ppp: { plugin: true, kmod: true, macvlan: true },
    policyRouting: true,
    conflict: { read: true, foreign: 0 },
    mwan3: { config: false, running: false },
    pkgDb: { apk: true, opkg: false },
    uid: 0,
    overlayFreeKb: 4_194_304,
    signing: { usign: true, key: true },
    cabundle: true
  }
}

/**
 * `bm.agent readiness`'s reply for a router with nothing wrong at all - `ok`,
 * `ready`, no `problem`, nothing missing. `fakeAgent`'s default `readiness`
 * handler answers this so that a test seeding one of the fixtures in
 * `tests/helpers/router.ts` gets a fully-ready router without also having to
 * hand-write eighteen rows; a test about a SPECIFIC finding overrides just the
 * piece it needs - `over.facts` is shallow-merged onto the healthy set, and
 * every other top-level key is replaced whole when given.
 */
export function healthyReadiness(
  over: {
    rows?: Array<Record<string, unknown>>
    groups?: Array<Record<string, unknown>>
    cards?: Array<Record<string, unknown>>
    state?: string
    problem?: string
    hookArmed?: Record<string, unknown>
    facts?: Record<string, unknown>
  } = {}
): Record<string, unknown> {
  return {
    ok: true,
    rows: over.rows ?? healthyRows(),
    groups: over.groups ?? [],
    cards: over.cards ?? READINESS_CARDS,
    state: over.state ?? 'ready',
    problem: over.problem ?? '',
    hookArmed: over.hookArmed ?? { armed: true, read: true, hook: true, configs: 1, readConfigs: 1, reason: null },
    facts: { ...healthyFacts(), ...(over.facts ?? {}) }
  }
}

// ------------------------------------------------------------------ state

/** Everything the daemon would answer from, as one object a test may edit. */
export interface AgentState {
  /**
   * The daemon's own `apiVersion` - what `info` answers and what
   * `policyRefusal` checks every call's arguments against. Defaults to the
   * contract file's own current version (3 today), the same convention
   * `tests/helpers/wanbind.ts` seeds `WanbindState.apiVersion` with.
   */
  apiVersion: number
  /**
   * The method names `info` publishes, which is how a caller tells what this
   * build actually serves rather than what its release number implies
   * (`bm.agent info` has carried them since 2.6.0). Defaults to every method
   * the contract lists for this object.
   */
  methods: string[]
  release: string
  schema: number
  dataSchema: number | null
  enabled: boolean
  updateUrl: string
  /** The flat capability list `openwrt/main/agent/client.ts hasFeature` reads - `['binding','direct','pppoe']`. */
  provides: string[]
  features: AgentFeatureRow[]
  guard: AgentGuardState
  tune: AgentTuneValues
  tunePersisted: Record<string, number>
  capacity: Record<string, unknown>
  /** `config_snapshot`'s own record, so `config_list`'s minimal fallback and a test's own assertions can agree on what exists. */
  snapshots: Array<{ id: string; at: number; packages: string[]; reason: string }>
  devices: AgentDeviceRow[]
  interfaces: AgentInterfaceRow[]
  /**
   * What `dashboard` answers with, or null for an agent that has sampled
   * nothing yet.
   *
   * Every timestamp in it is on the router's MONOTONIC clock, the way
   * `bm.lib.clock.millis()` answers - which is the whole reason the module has
   * to re-stamp them, so a fixture that used `Date.now()` here would agree
   * with a module that forgot to.
   */
  overview: AgentOverview | null
  series: Array<Record<string, unknown>>
  /** The sampler is running, because somebody asked for `watch`. */
  sampling: boolean
}

/** `bm/agent/model/dashboard.uc overview()`, as one seedable object. */
export interface AgentOverview {
  t: number
  sys: {
    uptimeSec: number
    uptimeLabel: string
    bootAt: number
    memTotal: number
    memFree: number
    memUsed: number
    memPct: number
    load1: number | null
    cpus: number
  }
  counts: Record<string, number | null>
  ifaces: Array<Record<string, unknown>>
  poolAgg: Record<string, number>
  read: boolean
  auditing: { done: number; total: number } | null
}

/**
 * One sample, on the router's own monotonic clock.
 *
 * `at` is "milliseconds since this router booted", so a router up for an hour
 * samples at 3,600,000 - and an interface that came up ten minutes ago has
 * `upSince: 3_000_000`. Nothing here is a date.
 */
export function agentOverview(
  over: Partial<Omit<AgentOverview, 'sys'>> & { sys?: Partial<AgentOverview['sys']> } = {}
): AgentOverview {
  const at = over.t ?? 3_600_000
  const uptimeSec = over.sys?.uptimeSec ?? 3_600
  return {
    t: at,
    sys: {
      uptimeSec,
      uptimeLabel: '1h 0m',
      bootAt: at - uptimeSec * 1_000,
      memTotal: 262_144,
      memFree: 131_072,
      memUsed: 131_072,
      memPct: 50,
      load1: 0.25,
      cpus: 2,
      ...(over.sys ?? {})
    },
    counts: {
      ifTotal: 3,
      ifOmitted: 0,
      wanUp: 1,
      wanErr: 0,
      pppDial: 0,
      devices: 4,
      bound: 2,
      waiting: 1,
      wanFree: 1,
      wanErrBound: 0,
      directOk: 0,
      directHeld: 0,
      ...(over.counts ?? {})
    },
    ifaces: over.ifaces ?? [
      {
        name: 'wan',
        proto: 'dhcp',
        device: 'eth0',
        status: 'up',
        ipv4: '10.0.0.2/24',
        upSince: at - 600_000,
        uptimeLabel: '10m',
        rxRate: 1_000,
        txRate: 2_000
      }
    ],
    poolAgg: {
      total: 2,
      up: 1,
      dialing: 0,
      error: 0,
      stopped: 1,
      rx: 3_000,
      tx: 4_000,
      ...(over.poolAgg ?? {})
    },
    read: over.read ?? true,
    auditing: over.auditing ?? null
  }
}

export interface AgentCall {
  verb: string
  args: Record<string, unknown>
}

export type AgentAnswer = (args: Record<string, unknown>, state: AgentState) => unknown | ModuleExecResult

export interface AgentDaemon {
  state: AgentState
  calls: AgentCall[]
  /**
   * The guard record, as the other two daemons reach it.
   *
   * On a router there is one record in one process and `bm.wanbind` and
   * `bm.pppoe` ask this agent for it over the bus. Handing this object to
   * `fakeWanbind`/`fakePppoe` is what makes a test's three fakes agree about
   * one snapshot, the way three processes on a router do.
   */
  guardBus(policy?: 'auto' | 'off'): GuardBus
  answer(command: string): ModuleExecResult | null
  on(verb: string, answer: AgentAnswer): void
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

/**
 * A daemon whose answers come from `seed`, with everything else at its
 * default - one healthy `bm-agent` carrying no feature package, the way a
 * freshly-installed agent with neither `bm-wanbind` nor `bm-pppoe-pool` on
 * the router answers.
 */
export function fakeAgent(seed: Partial<AgentState> = {}): AgentDaemon {
  const state: AgentState = {
    apiVersion: seed.apiVersion ?? contractApiVersion('bm.agent'),
    methods: seed.methods ?? methodNames('bm.agent'),
    release: seed.release ?? packageRelease(),
    schema: seed.schema ?? 2,
    dataSchema: seed.dataSchema ?? 2,
    enabled: seed.enabled ?? true,
    updateUrl: seed.updateUrl ?? '',
    provides: seed.provides ?? [],
    features: seed.features ?? [],
    guard: seed.guard ?? { ...UNARMED },
    tune: seed.tune ?? { ...DEFAULT_TUNE },
    tunePersisted: seed.tunePersisted ?? { 'net.netfilter.nf_conntrack_max': DEFAULT_TUNE.conntrack_max ?? 0 },
    capacity: seed.capacity ?? defaultCapacity(),
    snapshots: seed.snapshots ?? [],
    devices: seed.devices ?? [],
    interfaces: seed.interfaces ?? [],
    overview: seed.overview === undefined ? agentOverview() : seed.overview,
    series: seed.series ?? [],
    sampling: seed.sampling ?? false
  }

  const calls: AgentCall[] = []
  const overrides = new Map<string, AgentAnswer>()
  let snapshotSeq = 0

  const info = () => ({
    name: 'bm-agent',
    release: state.release,
    apiVersion: state.apiVersion,
    schema: state.schema,
    dataSchema: state.dataSchema,
    started: 1_700_000_000,
    uptime: 600,
    enabled: state.enabled,
    updateUrl: state.updateUrl,
    features: state.features,
    provides: state.provides,
    guard: guardStatus(),
    interfaces: {},
    contractRev: null,
    methods: state.methods,
    native: {},
    limits: { pageMax: 500, replyBudget: 524_288, dumpMax: 5_000 },
    backend: 'ucode',
    arch: null,
    guardPolicy: 'off',
    featuresRead: true
  })

  function guardStatus(): unknown {
    if (!state.guard.armed) return { armed: false }
    return {
      armed: true,
      snapshot: state.guard.snapshot,
      reason: state.guard.reason,
      armedAt: state.guard.armedAt,
      deadline: state.guard.deadline,
      remaining: state.guard.remaining
    }
  }

  const defaults: Record<string, AgentAnswer> = {
    info: () => info(),
    // The default road every test that just wants "a ready router" takes:
    // `probe/road.ts readRouter` calls this once the opening round trip says
    // the agent is usable and publishes the verb. A test about a SPECIFIC
    // reading overrides it with `daemon.on('readiness', () => healthyReadiness({...}))`.
    readiness: () => healthyReadiness(),
    guard_status: () => guardStatus(),
    // `agent/ctl/guard.uc arm()`: takes a snapshot, starts the countdown.
    guard_arm: (args) => {
      const timeout = typeof args.timeout === 'number' ? Math.trunc(args.timeout) : 120
      snapshotSeq += 1
      const snapshot = `guard-${snapshotSeq}`
      state.guard = {
        armed: true,
        snapshot,
        reason: typeof args.reason === 'string' ? args.reason : '',
        armedAt: 1_700_000_000,
        deadline: 1_700_000_000 + timeout,
        remaining: timeout
      }
      return { ok: true, snapshot, deadline: state.guard.deadline, timeout }
    },
    guard_confirm: () => {
      if (!state.guard.armed) return { ok: false, reason: 'nothing is armed' }
      const snapshot = state.guard.snapshot
      state.guard = { ...UNARMED }
      return { ok: true, snapshot }
    },
    guard_cancel: () => {
      if (!state.guard.armed) return { ok: false, reason: 'nothing is armed' }
      const snapshot = state.guard.snapshot
      state.guard = { ...UNARMED }
      return { ok: true, snapshot, restored: [] }
    },
    config_snapshot: (args) => {
      snapshotSeq += 1
      const id = `snap-${snapshotSeq}`
      const entry = {
        id,
        at: 1_700_000_000,
        packages: ['bm_agent'],
        reason: typeof args.reason === 'string' ? args.reason : ''
      }
      state.snapshots.push(entry)
      return { ok: true, id, packages: entry.packages }
    },
    config_list: () => ({
      snapshots: state.snapshots.map((entry) => ({ id: entry.id, at: entry.at, reason: entry.reason }))
    }),
    capacity: () => state.capacity,
    tune_get: () => ({
      ok: true,
      values: state.tune,
      persisted: state.tunePersisted,
      file: '/etc/sysctl.d/60-bm-scale.conf'
    }),
    // `agent/ctl/tune.uc apply()`: only the keys the caller actually sent reach the allowlist.
    tune_set: (args) => {
      // Only the keys the caller actually sent reach the allowlist
      // (`agent/ctl/tune.uc apply()`), one field at a time - a generic
      // `state.tune[key] = value` over a union key is what TypeScript will
      // not let this file assert is sound, and it is right not to.
      const applied: Record<string, number> = {}
      if (typeof args.conntrack_max === 'number') {
        state.tune.conntrack_max = Math.trunc(args.conntrack_max)
        applied.conntrack_max = state.tune.conntrack_max
      }
      if (typeof args.gc_thresh1 === 'number') {
        state.tune.gc_thresh1 = Math.trunc(args.gc_thresh1)
        applied.gc_thresh1 = state.tune.gc_thresh1
      }
      if (typeof args.gc_thresh2 === 'number') {
        state.tune.gc_thresh2 = Math.trunc(args.gc_thresh2)
        applied.gc_thresh2 = state.tune.gc_thresh2
      }
      if (typeof args.gc_thresh3 === 'number') {
        state.tune.gc_thresh3 = Math.trunc(args.gc_thresh3)
        applied.gc_thresh3 = state.tune.gc_thresh3
      }
      if (typeof args.flow_offload === 'boolean') {
        state.tune.flow_offload = args.flow_offload
      }
      return {
        ok: true,
        applied,
        persisted: true,
        file: '/etc/sysctl.d/60-bm-scale.conf',
        flowOffload: state.tune.flow_offload,
        reloaded: true
      }
    },
    devices: (args) => {
      // `ctl/metrics.uc devices()`: always fully windowed, `filtered` (not
      // `filteredCount`) is `window()`'s own field name, carried through unchanged.
      const { rows, envelope } = page('bm.agent', 'devices', args, state.devices)
      return { ok: true, read: true, devices: rows, ...envelope }
    },
    interfaces: (args) => {
      const { rows, envelope } = page('bm.agent', 'interfaces', args, state.interfaces)
      return { ok: true, read: true, auditing: null, source: 'dump', interfaces: rows, ...envelope }
    },
    // `ctl/metrics.uc dashboard()`: the ring and the last view, with `watch`
    // keeping the sampler alive. Not paged - the series is bounded by
    // construction at sixty points, which is the one reason a list verb in
    // that tree answers unwindowed.
    dashboard: (args, current) => {
      if (args.watch === true) current.sampling = true
      const view = current.overview
      return {
        overview: view,
        series: [...current.series],
        sampling: current.sampling,
        watchedUntil: current.sampling ? 60_000 : 0,
        sampledAt: view ? view.t : 0,
        read: view !== null && view.read !== false
      }
    }
  }

  return {
    state,
    calls,
    guardBus: (policy = 'off') => ({
      policy,
      arm: (reason) => {
        // `bm/agent/ctl/guard.uc arm()`: one at a time, and the sentence a
        // second caller gets is the one `guarded.uc` matches on by text.
        if (state.guard.armed) {
          return {
            ok: false,
            snapshot: '',
            reason: 'a guard is already armed - confirm or cancel it first'
          }
        }
        snapshotSeq += 1
        const snapshot = `guard-${snapshotSeq}`
        state.guard = {
          armed: true,
          snapshot,
          reason,
          armedAt: 1_700_000_000,
          deadline: 1_700_000_120,
          remaining: 120
        }
        return { ok: true, snapshot, reason: '' }
      },
      status: () => ({ armed: state.guard.armed, snapshot: state.guard.snapshot })
    }),
    on: (verb, answerFor) => {
      overrides.set(verb, answerFor)
    },
    payloads: (verb) => calls.filter((call) => call.verb === verb).map((call) => call.args),
    count: (verb) => calls.filter((call) => call.verb === verb).length,
    answer: (command) => {
      const call = parseUbusCall('bm.agent', command)
      if (!call) return null
      calls.push(call)
      const refusal = policyRefusal('bm.agent', call.verb, call.args, state.apiVersion)
      if (refusal) return refusal
      const handler = overrides.get(call.verb) ?? defaults[call.verb]
      if (!handler) return OK(JSON.stringify(minimalReply('bm.agent', call.verb)))
      const reply = handler(call.args, state)
      if (isExecResult(reply)) return reply
      return OK(reply === undefined ? '' : JSON.stringify(reply))
    }
  }
}
