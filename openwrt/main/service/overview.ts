/**
 * Push one overview, put its point on the live ring, and offer it to the
 * archive.
 *
 * `buildOverview` used to live here too - the fast shell sweep's own
 * projection of a `RouterModel` into an `OpenWrtOverview`, with the managed
 * pool counted out of the interface dump and the binding/PPPoE totals folded
 * in through `FastSweepHooks`. T83 removed it along with the sweep: the
 * dashboard is `bm.agent dashboard`'s own payload now (`poll.ts
 * projectOverview`), already built router-side, so there is nothing left on
 * this side to assemble - only to push.
 */
import type { OpenWrtOverview, OpenWrtSeriesPoint } from '../types'
import { sampleHistory } from './history'
import type { SweepRuntime } from './runtime'

/** How far back the live chart under the tiles reaches. */
const SERIES_WINDOW_MS = 5 * 60 * 1_000

/**
 * Push one overview, put its point on the live ring, and offer it to the
 * archive.
 *
 * Shared by both ticks rather than written twice: `poll.ts` builds an
 * overview out of `bm.agent dashboard` and the health record travels inside
 * whichever tick calls this, and from here on there must be no difference
 * between the two - the same ring, the same window, the same `addHistory`
 * cadence.
 */
export function publishOverview(runtime: SweepRuntime, overview: OpenWrtOverview): void {
  runtime.lastFastT = overview.t
  runtime.overview = overview
  const point: OpenWrtSeriesPoint = {
    t: overview.t,
    rx: overview.poolAgg.rx,
    tx: overview.poolAgg.tx,
    wanUp: overview.counts.wanUp,
    wanErr: overview.counts.wanErr,
    devices: overview.counts.devices,
    bound: overview.counts.bound,
    waiting: overview.counts.waiting,
    wanFree: overview.counts.wanFree,
    wanErrBound: overview.counts.wanErrBound,
    pppDial: overview.counts.pppDial,
    directOk: overview.counts.directOk,
    directHeld: overview.counts.directHeld,
    load1: overview.sys.load1,
    memPct: overview.sys.memPct
  }
  runtime.series.push(point)
  const cutoff = point.t - SERIES_WINDOW_MS
  while (runtime.series.length && runtime.series[0].t < cutoff) runtime.series.shift()
  runtime.ctx.emit('overview', overview)
  runtime.ctx.emit('series', point)
  // The archive behind the charts, paced by `historySampleSec` rather than by
  // whichever tick happens to be running. The live tail the chart draws on top
  // of it is the `series` point above.
  sampleHistory(runtime, point.t)
}
