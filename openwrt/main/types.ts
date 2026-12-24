/** Live state read off the router's own agent, over ubus. */
import type { ValueBadge } from '@shared/module-ui'

export interface RouterSystemState {
  uptimeSec: number
  load1: number | null
  memTotal: number
  memFree: number
}

export interface Ipv4Address {
  addr: string
  mask: number
}

export interface IfaceState {
  /** Logical UCI interface name (`lan`, `wan`, `pd00001`, ...). */
  name: string
  proto: string
  device: string
  l3Device: string
  up: boolean
  pending: boolean
  ipv4?: Ipv4Address
  uptimeSec: number
  errorCode?: string
  /** Present on releases that include it in `bm.agent interfaces`. */
  ip4Table?: number
}

export interface Lease {
  /** Absolute Unix expiry time in seconds, rebased onto the app's clock. Zero means a static/infinite lease. */
  expires: number
  /**
   * True when there was no router clock to rebase this expiry against - no
   * `bm.agent info` has answered with a usable `started`/`uptime` yet, the way
   * a freshly booted agent or one still starting up does not. `expires` is
   * then the router's own epoch and cannot be compared with anything here, so
   * nothing does: the lease counts as active and its remaining time reads
   * "unknown" rather than being turned into a number that is wrong by however
   * far the two clocks are apart. See `service/model.ts` for where the clock
   * itself comes from.
   */
  expiresUnknown?: boolean
  mac: string
  ip: string
  host: string
  /**
   * The WAN this lease currently goes out over, as the router's own join
   * (`bm.agent devices` `wan`) - empty when nothing has bound it yet. It is
   * `queries.ts`'s fallback for a device table asked before this module's own
   * binder cache has answered.
   */
  wan?: string
}

/**
 * One sample of the router, built from `bm.agent interfaces` and `bm.agent
 * devices` (`service/model.ts`). It used to also carry the managed pool's own
 * counters, the numeric rule table and per-device byte rates - `poolDev`,
 * `rules` and `rates` - which were the fast shell sweep's own reading of
 * `/proc/net/dev` and `ip -4 rule show`; T83 removed the shell sweep and, with
 * it, the module's own copy of numbers the router now answers for directly
 * (the pool counts on `bm.agent dashboard`'s `poolAgg`, an address's WAN on
 * `bm.agent devices`' own `wan` join).
 */
export interface RouterModel {
  t: number
  sys: RouterSystemState
  ifaces: IfaceState[]
  leases: Lease[]
}

export interface PppoeInputRow {
  user: string
  pass: string
  vlan?: number
}

export interface PppoeParseError {
  line: number
  reason: string
}

export interface PppoeListResult {
  rows: PppoeInputRow[]
  errors: PppoeParseError[]
  /** Usernames occurring more than once, in first-duplicate order. */
  duplicates: string[]
}

export interface OpenWrtSeriesPoint {
  t: number
  rx: number
  tx: number
  wanUp: number
  wanErr: number
  devices: number | null
  /**
   * What WAN Binding is actually achieving. Both numbers were computed and
   * published on every tick and then thrown away: with no point and no history
   * behind them, a pool that ran dry overnight left the two counters sitting at
   * their current values and no way to see when the waiting queue started.
   */
  bound: number | null
  waiting: number | null
  /**
   * The rest of what the two automations are doing, kept beside the pair above
   * for the same reason: each of these is unreadable on its own. `wanFree`
   * against `waiting` separates a full pool from a stalled one; `pppDial`
   * against `wanUp` separates a pool that is redialling from one that is
   * simply down; and `directHeld` against `directOk` is the only way to see a
   * hand-placed binding whose WAN went away, since holding it is the correct
   * behaviour and nothing else reports it.
   */
  wanFree: number | null
  wanErrBound: number | null
  pppDial: number
  directOk: number | null
  directHeld: number | null
  /** Router health, so a throughput dip can be read against the load that caused it. */
  load1: number | null
  memPct: number
}

export interface OpenWrtOverviewCounts {
  /** Every interface in the sample, pool sessions included. */
  ifTotal: number
  /**
   * How many of those `ifaces` does not carry. Managed pool sessions are never
   * listed - they are what `poolAgg` counts - and the remainder is capped, so
   * without this the dashboard's interface table simply stopped at 64 rows and
   * said nothing about the other five thousand.
   */
  ifOmitted: number
  wanUp: number
  wanErr: number
  devices: number | null
  bound: number | null
  waiting: number | null
  /**
   * The four the charts need and the tiles do not. They live here rather than
   * being derived where they are drawn because a spec cannot sum anything: a
   * `chart` block reads keys off a point, so every number a chart shows has to
   * exist as a key by the time the point is written.
   */
  wanFree: number | null
  wanErrBound: number | null
  pppDial: number
  directOk: number | null
  directHeld: number | null
}

export interface PoolAggregate {
  total: number
  up: number
  dialing: number
  error: number
  stopped: number
  rx: number
  tx: number
  /** UI-friendly aliases; values are still bytes per second. */
  rxRate: number
  txRate: number
}

export interface OverviewIface {
  name: string
  proto: string
  device: string
  status: string
  statusBadges: ValueBadge[]
  ipv4: string
  /**
   * App-clock time this interface came up, or 0 when it is not up. The renderer
   * turns it into "4h 12m" and keeps counting; `uptimeLabel` is the same fact
   * frozen at the moment of the sample and is kept only for compatibility.
   */
  upSince: number
  uptimeLabel: string
  rxRate: number
  txRate: number
}

/** `RouterSystemState` with what the dashboard would otherwise recompute. */
export interface OverviewSystem extends RouterSystemState {
  uptimeLabel: string
  /** App-clock time the router booted; `duration` reads it as "6d 2h". */
  bootAt: number
  memUsed: number
  memPct: number
}

/**
 * Whether the collector itself is still working, pushed alongside the numbers
 * it produced. Without it a router that stopped answering left the dashboard
 * showing the last good sample indefinitely, with the reason for the freeze
 * only ever reaching `data/app.log`.
 */
export interface CollectorHealth {
  fastOk: boolean
  slowOk: boolean
  /** False while the last `bm.agent interfaces`/`devices` walk keeps failing. */
  dumpOk: boolean
  /** False when the automation reconcile threw on the last sample. */
  hookOk: boolean
  /** App-clock time of the last fast sample that produced a model. */
  lastFastT: number
  lastSlowT: number
  /** Latest collector failure, already trimmed; never command output. */
  lastError: string
}

export interface OpenWrtOverview {
  t: number
  /** When the slow tick (`tune_get`, `info`) last completed - 0 before the first one. */
  slowAt: number
  sys: OverviewSystem
  counts: OpenWrtOverviewCounts
  /** Pool members are omitted and this list is capped before it is pushed. */
  ifaces: OverviewIface[]
  poolAgg: PoolAggregate
  health: CollectorHealth
}
