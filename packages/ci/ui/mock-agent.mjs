// mock-agent.mjs - the mock router's bm.agent answers for the Overview and
// Maintenance pages (T77), `(args, {now, store}) => reply`, each checked
// against its contract reply map by fake-rpc.mjs before it leaves. What a
// write changes lands in `store` - this router's own state - so a snapshot
// taken appears in the list, a limit set is what the next read answers, an
// install job runs for as long as `store.installSeconds` says and then the
// package is there, and an update walks its eleven steps before its record
// says done. The router they describe: 2.6.0 on x86_64, 48 PPPoE sessions,
// two binding instances, booted an hour before the page opened.

const BOOT = Date.now() - 3_600_000
const sec = (ms) => Math.floor(ms / 1000)

/** The install table the agent carries (`bm/agent/model/install_plan.uc` GROUPS). */
export const GROUPS = [
  { key: 'pppoe', title: 'PPPoE support', packages: ['ppp', 'ppp-mod-pppoe', 'kmod-pppoe'], purpose: 'Dialing PPPoE sessions', optional: false },
  { key: 'macvlan', title: 'macvlan (per-slot MACs)', packages: ['kmod-macvlan'], purpose: 'Direct-mode pools that give each slot its own MAC', optional: true },
  { key: 'dnsmasq', title: 'DHCP leases', packages: ['dnsmasq'], purpose: 'Discovering LAN devices from DHCP leases', optional: false }
]

/** This router's state, made the first time any answer asks for it. */
export function routerState(store, now) {
  if (!store.agent) {
    const at = sec(now())
    store.agent = {
      snapshots: [
        { id: `${at - 86_400 * 9}-baseline`, at: at - 86_400 * 9, reason: 'baseline', baseline: true, release: '2.5.0', schema: 2, size: 18_432 },
        { id: `${at - 86_400 * 2}-manual`, at: at - 86_400 * 2, reason: 'manual', baseline: false, release: '2.6.0', schema: 3, size: 21_504 },
        { id: `${at - 7_200}-guard-pool_set`, at: at - 7_200, reason: 'guard-pool_set', baseline: false, release: '2.6.0', schema: 3, size: 21_760 },
        { id: `${at - 1_800}-guard-tune_set`, at: at - 1_800, reason: 'guard-tune_set', baseline: false, release: '2.6.0', schema: 3, size: 21_760 }
      ],
      tune: { conntrack_max: 65_536, gc_thresh1: 1_024, gc_thresh2: 2_048, gc_thresh3: 4_096, flow_offload: false },
      conntrackCount: 21_430,
      installed: new Set(['dnsmasq']),
      jobs: [],
      nextJob: 1,
      update: null,
      release: '2.6.0'
    }
  }
  return store.agent
}

// --------------------------------------------------------------- the numbers

function wave(t, period, low, high) {
  return Math.round(low + ((high - low) * (1 + Math.sin((t / period) * 2 * Math.PI))) / 2)
}

function sample(t) {
  return {
    t,
    wanUp: 46,
    wanErr: 2,
    pppDial: 1,
    devices: 412,
    bound: 380,
    waiting: 4,
    wanFree: 3,
    wanErrBound: 6,
    directOk: 0,
    directHeld: 0,
    rx: wave(t / 1000, 240, 9_000_000, 14_000_000),
    tx: wave(t / 1000 + 60, 300, 1_200_000, 2_600_000),
    load1: wave(t / 1000, 180, 20, 60) / 100,
    memPct: 31
  }
}

function dashboard(_args, { now, store }) {
  // The real sampler uses monotonic milliseconds since boot, not epoch seconds.
  const wall = now()
  store.dashboardBootAt ??= wall - 3_600_000
  const at = wall - store.dashboardBootAt
  const series = Array.from({ length: 60 }, (_, i) => sample(at - (59 - i) * 5000))
  const last = series.at(-1)
  return {
    overview: {
      t: at,
      sys: { uptimeSec: sec(at), uptimeLabel: '1h', bootAt: 0, memTotal: 2_048_000, memFree: 1_413_120, memUsed: 634_880, memPct: 31, load1: last.load1, cpus: 4 },
      counts: { ifTotal: 53, ifOmitted: 0, wanUp: 46, wanErr: 2, pppDial: 1, devices: 412, bound: 380, waiting: 4, wanFree: 3, wanErrBound: 6, directOk: 0, directHeld: 0 },
      ifaces: [],
      poolAgg: { total: 48, up: 45, dialing: 2, error: 1, stopped: 0, rx: last.rx, tx: last.tx },
      read: true,
      auditing: null
    },
    series,
    sampling: true,
    watchedUntil: at + 60_000,
    sampledAt: at,
    observedAt: at,
    read: true
  }
}

function stats(_args, { now }) {
  return { rssKb: 9_216, uptime: sec(now() - BOOT), served: 1_874 }
}

// ------------------------------------------------------------ readiness

const ROWS = [
  { card: 'system', key: 'openwrt', title: 'OpenWrt 25.12', status: 'ok', detail: 'x86/64, apk', group: '' },
  { card: 'system', key: 'fw4', title: 'firewall4', status: 'ok', detail: 'fw4 is running', group: '' },
  { card: 'pppoe', key: 'ppp', title: 'PPPoE tools', status: 'bad', detail: 'pppd and the rp-pppoe plugin are not installed', group: 'pppoe' },
  { card: 'binding', key: 'dnsmasq', title: 'DHCP leases', status: 'ok', detail: 'dnsmasq calls the lease hook', group: '' }
]

function readiness(_args, { now, store }) {
  const state = routerState(store, now)
  const pppoe = GROUPS[0].packages.every((name) => state.installed.has(name))
  const rows = ROWS.map((row) => (row.key === 'ppp' && pppoe ? { ...row, status: 'ok', detail: 'pppd and the rp-pppoe plugin are installed', group: '' } : row))
  const groups = pppoe ? [] : [GROUPS[0]].map(({ optional: _optional, ...group }) => group)
  return {
    ok: true,
    rows,
    groups,
    cards: [
      { key: 'system', title: 'This router', okNote: 'OpenWrt 25.12 with firewall4 and apk.' },
      { key: 'pppoe', title: 'PPPoE', okNote: 'Everything the dialer needs is installed.' },
      { key: 'binding', title: 'WAN Binding', okNote: 'Leases are seen as they happen.' }
    ],
    state: rows.some((row) => row.status === 'bad') ? 'attention' : 'ready',
    problem: '',
    hookArmed: { armed: true, read: true, hook: true, configs: 1, readConfigs: 1, reason: null }
  }
}

// `requirements` was answered here until 3.0.0. The verb left the bus at the
// cut-over (T84), and this mock only ever answers what the contract declares -
// `packages/ci/ui/fake-rpc.test.mjs` checks every handler against it by name,
// which is how this one was found rather than left answering a verb no page
// can call. `readiness` is what the Overview asks now.

// ------------------------------------------------------------- capacity

function capacity(_args, { now, store }) {
  const state = routerState(store, now)
  const at = sec(now())
  return {
    ok: true,
    at,
    estimate: false,
    // Every field of the contract's own `CapacityHardware`, because the mock is
    // held to the records (T83, O114): a reply that leaves one out is one no
    // router sends, and the page would be drawn against a shape it never meets.
    hardware: {
      board: 'QEMU Standard PC',
      arch: 'x86_64',
      target: 'x86/64',
      openwrt: '25.12.5',
      kernel: '6.6.73',
      cpus: 4,
      cpuModel: 'Intel(R) Celeron(R) J4125',
      memTotalKb: 2_048_000,
      memAvailableKb: 1_413_120,
      memAvailableEstimated: false,
      swapKb: 0,
      flashTotalKb: 122_880,
      flashFreeKb: 98_304,
      flashMount: '/overlay',
      nics: [
        { name: 'eth0', kind: 'pci', up: true, speedMbps: 1_000 },
        { name: 'eth1', kind: 'pci', up: true, speedMbps: 1_000 }
      ],
      nicCount: 2,
      nicsKnown: true,
      load1: 0.42,
      load5: 0.35,
      load15: 0.3
    },
    software: {
      release: '25.12.5',
      packages: { agent: state.release, wanbind: '2.6.0', pppoe: '2.6.0', luci: '2.6.0', ui: '2.6.0' },
      fw4: true,
      fw4Loaded: true,
      flowOffload: state.tune.flow_offload,
      flowOffloadKernel: true,
      hwOffload: { configured: false, capable: 'no' },
      conntrackMax: state.tune.conntrack_max,
      conntrackCount: state.conntrackCount,
      gcThresh1: state.tune.gc_thresh1,
      gcThresh2: state.tune.gc_thresh2,
      gcThresh3: state.tune.gc_thresh3,
      leaseMax: 1_000,
      leaseMaxDefault: false,
      native: { available: false, abi: 0, features: [], reason: 'No bmfast module in this fixture' }
    },
    load: {
      configured: {
        pools: [{ id: 'fpt', prefix: 'fpt', zone: 'bmwanpool', members: 48, legacy: false, tableBase: 10_000 }],
        members: 48,
        instances: 2,
        bindings: 12,
        prefsClaimed: 12,
        rangedClients: 0,
        zones: [{ name: 'bmwanpool', networks: 0, devices: 1 }],
        tables: {
          band: { from: 9_000, to: 9_999 },
          pools: [{ id: 'fpt', from: 10_000, to: 14_095 }],
          claimed: [{ name: 'wan', table: 9_000 }]
        }
      },
      live: { sessionsUp: 48, bound: 12, leases: 412, ipRules: 424, conntrackCount: state.conntrackCount },
      answered: { wanbind: true, pppoe: true },
      clients: 412,
      instanceId: 'bmi_aaa001'
    },
    needed: {
      memKb: 196_608,
      idleKb: 65_536,
      reserveKb: 131_072,
      conntrackFullKb: 41_943,
      cpus: 1,
      flashKb: 4_496,
      flowOffload: false,
      conntrackMax: 131_072,
      gcThresh1: 2_048,
      gcThresh2: 4_096,
      gcThresh3: 8_192,
      conntrackMemCapped: false,
      leaseMax: 512,
      prefs: 12,
      pools: 1
    },
    requirements: [],
    issues:
      state.tune.conntrack_max < 131_072
        ? [{ key: 'conntrack-max', level: 'warning', label: 'Connection tracking is small for this load', detail: 'The table holds 65536 entries; 48 sessions and 412 clients want about 131072.', fix: { kind: 'tune_set', args: { conntrack_max: 131_072 } }, values: { have: state.tune.conntrack_max, want: 131_072 } }]
        : [],
    tiers: {
      sessions: { current: 's0', label: 'Up to 500 sessions', needs: [], next: { at: 501, label: 'Up to 2000 sessions', changes: ['conntrack 262144'] } },
      bindings: { current: 'b0', label: 'Up to 64 bindings', needs: [], next: { at: 65, label: '65 to 500 bindings', changes: ['dnsmasq lease ceiling'] } }
    },
    ceiling: {
      sessions: 1_800,
      bindings: 4_000,
      limitedBy: { sessions: 'memory', bindings: 'lease' },
      dimensions: {
        memory: { sessions: 1_800, bindings: 4_000 },
        cpu: { sessions: 64, bindings: 64 },
        pool: { sessions: 4_096, bindings: null },
        conntrack: { sessions: 2_048, bindings: 2_048 },
        neigh: { sessions: null, bindings: 3_072 },
        lease: { sessions: null, bindings: 1_000 },
        band: { sessions: null, bindings: 988 },
        dump: 1_160
      },
      basis: {
        kbPerSession: 320,
        kbPerBinding: 8,
        kbPerClient: 6,
        reserveKb: 131_072,
        calibrated: false,
        calibratedOn: 'nothing yet - these are working numbers until a rig measures them',
        arch: 'x86_64',
        archMatch: true,
        definition: 'sessions is how many would fit with the bindings and clients unchanged; bindings is the same the other way round'
      }
    },
    stability: { level: state.tune.conntrack_max < 131_072 ? 'at-risk' : 'stable', reason: state.tune.conntrack_max < 131_072 ? 'Connection tracking is small for this load.' : '' },
    cachedAt: at,
    fresh: true
  }
}

// ---------------------------------------------------------------- tuning

const BOUNDS = { conntrack_max: [16_384, 4_194_304], gc_thresh1: [128, 1_048_576], gc_thresh2: [128, 1_048_576], gc_thresh3: [128, 1_048_576] }

function tuneGet(_args, { now, store }) {
  const state = routerState(store, now)
  return { ok: true, values: { ...state.tune, conntrack_count: state.conntrackCount }, persisted: { ...state.tune }, file: '/etc/sysctl.d/60-bm-scale.conf' }
}

/** The agent's own refusal order (`bm/agent/ctl/tune.uc` `refusal()`): bounds, the threshold order, then the live count. */
function tuneSet(args, { now, store }) {
  const state = routerState(store, now)
  for (const [key, [low, high]] of Object.entries(BOUNDS)) {
    if (key in args && (!Number.isInteger(args[key]) || args[key] < low || args[key] > high)) return { ok: false, reason: `${key} has to be ${low} to ${high}` }
  }
  const merged = { ...state.tune, ...args }
  if (merged.gc_thresh1 > merged.gc_thresh2) return { ok: false, reason: 'gc_thresh1 cannot be above gc_thresh2' }
  if (merged.gc_thresh2 > merged.gc_thresh3) return { ok: false, reason: 'gc_thresh2 cannot be above gc_thresh3' }
  if ('conntrack_max' in args && args.conntrack_max < state.conntrackCount) {
    return { ok: false, reason: `conntrack_max ${args.conntrack_max} is below the ${state.conntrackCount} connections this router is tracking right now, and the ones that did not fit would be dropped` }
  }
  state.tune = { ...merged }
  return { ok: true, applied: { ...args }, persisted: true, file: '/etc/sysctl.d/60-bm-scale.conf', flowOffload: state.tune.flow_offload, reloaded: 'flow_offload' in args }
}

export const agentAnswers = {
  'bm.agent stats': stats,
  'bm.agent dashboard': dashboard,
  'bm.agent readiness': readiness,
  'bm.agent capacity': capacity,
  'bm.agent tune_get': tuneGet,
  'bm.agent tune_set': tuneSet
}
