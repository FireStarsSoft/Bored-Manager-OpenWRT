// mock-daemons.mjs - the mock router's bm.wanbind and bm.pppoe `stats` the
// Overview draws (T77; `bm.wanbind info` is mock-wanbind.mjs's since T79), and bm.status - the answer rpcd itself gives when the
// daemons are stopped (scenario `stopped`), which the Overview's fallback is
// drawn from. The PPPoE pool list (`bm.pppoe info`) is T78's; the Overview
// reads the pool daemon's `stats` only.

const BOOT = Date.now() - 3_600_000
const sec = (ms) => Math.floor(ms / 1000)

const NO_UNVERIFIED = { written: 1_806, verified: 1_806, unverified: 0, removed: 12, lastUnverified: [] }

function wanbindStats(_args, { now }) {
  return { rssKb: 7_424, uptime: sec(now() - BOOT), served: 902, netlink: NO_UNVERIFIED }
}

function pppoeStats(_args, { now }) {
  return { rssKb: 11_264, uptime: sec(now() - BOOT), served: 1_310, ticks: 720, eventsHandled: 5_812, redials: 3, sessions: 48, queueDepth: 0, lastPassMs: 18 }
}

const SERVICES = ['bm-agent', 'bm-wanbind', 'bm-pppoe']

function statusInfo(_args, { scenario }) {
  return {
    apiVersion: 1,
    methods: ['info', 'config'],
    features: [
      { name: 'bm-agent', version: '2.6.0' },
      { name: 'bm-wanbind', version: '2.6.0' },
      { name: 'bm-pppoe-pool', version: '2.6.0' },
      { name: 'bm-ui', version: '2.6.0' },
      { name: 'luci-app-bm', version: '2.6.0' }
    ],
    featuresRead: true,
    provides: ['agent', 'binding', 'direct', 'pppoe', 'ui', 'luci'],
    dataSchema: 3,
    services: SERVICES.map((name) => ({ name, running: scenario !== 'stopped' }))
  }
}

/** Five (package, type) pairs are answered, credentials already stripped (`bm/agent/ctl/status.uc`). */
const SECTIONS = {
  'bm_wanbind instance': [
    { name: 'home', index: 0, options: { enabled: '1', lan: 'lan', clients_per_wan: '8' }, hasPassword: false },
    { name: 'guests', index: 1, options: { enabled: '0', lan: 'guest', clients_per_wan: '4' }, hasPassword: false }
  ],
  'bm_pppoe pool': [
    { name: 'fpt', index: 0, options: { enabled: '1', vlan: '101', mode: 'multi' }, hasPassword: true },
    { name: 'vnpt', index: 1, options: { enabled: '1', vlan: '102', mode: 'single' }, hasPassword: false }
  ],
  'bm_agent agent': [{ name: 'main', index: 0, options: { guard: 'off' }, hasPassword: false }],
  'bm_wanbind wanbind': [{ name: 'main', index: 0, options: { enabled: '1', interval: '30' }, hasPassword: false }],
  'bm_pppoe pppoe': [{ name: 'main', index: 0, options: { enabled: '1' }, hasPassword: false }]
}

function statusConfig(args) {
  const key = `${String(args.package)} ${String(args.type)}`
  const sections = SECTIONS[key]
  if (!sections) return { ok: false, reason: 'type-not-allowed', package: String(args.package), type: String(args.type) }
  return { ok: true, package: String(args.package), type: String(args.type), sections: sections.map((one) => ({ ...one, options: { ...one.options } })), read: true, bytes: 412, budget: 65_536 }
}

export const daemonAnswers = {
  'bm.wanbind stats': wanbindStats,
  'bm.pppoe stats': pppoeStats,
  'bm.status info': statusInfo,
  'bm.status config': statusConfig
}
