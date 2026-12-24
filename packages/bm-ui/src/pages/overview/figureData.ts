import type { Daemons } from './useOverview'
import type { DashboardReply } from '@contract/bm-agent.replies.gen'

/**
 * The Overview's numbers in one shape, from whichever road the router allows
 * (O115): `bm.agent dashboard` on an agent that names it, or the 2.5.0 reads
 * - each daemon's own `info` - on one that does not. `null` is "not read",
 * never zero: a tile reading a confident 0 beside a card that says "not
 * answering" is the page contradicting itself (the contract's own note on
 * `OverviewCounts`).
 *
 * Rates are BITS per second here: the daemons count bytes (`rxBps` is bytes,
 * the dashboard's `rx` is bytes per second), and a line is sold in bits.
 */
export type Figures = {
  sessions: { up: number; dialing: number; error: number; stopped: number; total: number } | null
  clients: { bound: number; waiting: number } | null
  wans: { up: number; error: number } | null
  throughput: { rx: number; tx: number } | null
  memPct: number | null
  /** Epoch seconds and bits/s, oldest first. Dashboard uses the browser clock; legacy info uses the router clock. */
  series: ReadonlyArray<{ t: number; rx: number; tx: number }>
}

type Dashboard = DashboardReply

const num = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null)

export function fromDashboard(reply: Dashboard | null, receivedAt: number): Figures | null {
  const view = reply?.overview
  if (!view || reply?.read === false || view.read === false) return null
  const counts = view.counts
  const pool = view.poolAgg
  const bound = num(counts?.bound)
  const waiting = num(counts?.waiting)
  // Router stamps are monotonic milliseconds, never epoch seconds. The
  // reply's observation time also preserves the age of an idle cached ring.
  // Older agents expose only sampledAt, so cache age is unavailable there.
  const observedAt = num(reply?.observedAt) ?? num(reply?.sampledAt) ?? num(view.t)
  return {
    sessions: pool ? { up: pool.up, dialing: pool.dialing, error: pool.error, stopped: pool.stopped, total: pool.total } : null,
    clients: bound !== null && waiting !== null ? { bound, waiting } : null,
    wans: counts ? { up: counts.wanUp, error: counts.wanErr } : null,
    throughput: pool ? { rx: pool.rx * 8, tx: pool.tx * 8 } : null,
    memPct: num(view.sys?.memPct),
    series: observedAt === null ? [] : (reply?.series ?? []).map((point) => ({
      t: (receivedAt - Math.max(0, observedAt - point.t)) / 1000,
      rx: point.rx * 8,
      tx: point.tx * 8
    }))
  }
}

/** The 2.5.0 road: sums over each pool and each instance, as the retired overview made them. */
export function fromDaemons(daemons: Daemons | null, history: ReadonlyArray<{ t: number; rx: number; tx: number }>): Figures {
  const pool = daemons?.pppoe?.ok ? daemons.pppoe.data : null
  const binding = daemons?.wanbind?.ok ? daemons.wanbind.data : null
  let sessions: Figures['sessions'] = null
  let throughput: Figures['throughput'] = null
  if (pool) {
    sessions = { up: 0, dialing: 0, error: 0, stopped: 0, total: 0 }
    throughput = { rx: 0, tx: 0 }
    for (const one of pool.pools ?? []) {
      sessions.up += one.up ?? 0
      sessions.dialing += one.dialing ?? 0
      sessions.error += one.error ?? 0
      sessions.stopped += one.stopped ?? 0
      sessions.total += one.members ?? 0
      throughput.rx += (one.rate?.rxBps ?? 0) * 8
      throughput.tx += (one.rate?.txBps ?? 0) * 8
    }
  }
  let clients: Figures['clients'] = null
  if (binding) {
    // `instances` is the pools and `core` the addresses bound by hand: two
    // lists of two things, both on this one reply. `held`, `fallback` and
    // `stranded` are in neither number - none of them is waiting for anything.
    clients = { bound: binding.core?.bound ?? 0, waiting: binding.core?.waiting ?? 0 }
    for (const one of binding.instances ?? []) {
      clients.bound += one.bound ?? 0
      clients.waiting += one.waiting ?? 0
    }
  }
  return { sessions, clients, wans: null, throughput, memPct: null, series: history }
}
