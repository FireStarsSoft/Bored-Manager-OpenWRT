import { describe, expect, it } from 'vitest'

import { answers } from '../../../../ci/ui/mock-answers.mjs'
import type { DashboardReply } from '@contract/bm-agent.replies.gen'
import { fromDashboard } from './figureData'

const received = 1_789_944_297_000
// Clock shape of a lab VM sample:
// a monotonic sample near 5,139,071 ms while epoch time is 1,789,944,297 s.
const dashboard = (): DashboardReply => {
  const base = answers['bm.agent dashboard']({}, { now: Date.now, store: {}, scenario: 'normal' }) as DashboardReply
  return {
    ...base,
    read: true,
    sampledAt: 5_139_071,
    observedAt: 5_141_071,
    overview: { ...base.overview!, t: 5_139_071, read: true, sys: { ...base.overview!.sys, uptimeSec: 5140, bootAt: -929 } },
    series: [
      { ...base.series![0], t: 5_134_071, rx: 125, tx: 250 },
      { ...base.series![1], t: 5_139_071, rx: 250, tx: 500 }
    ]
  }
}

describe('dashboard chart clocks', () => {
  it('maps router monotonic milliseconds to receipt epoch seconds including cache age', () => {
    expect(fromDashboard(dashboard(), received)?.series).toEqual([
      { t: 1_789_944_290, rx: 1000, tx: 2000 },
      { t: 1_789_944_295, rx: 2000, tx: 4000 }
    ])
  })

  it('keeps an idle cached ring old instead of moving its last point to now', () => {
    const reply = dashboard()
    reply.observedAt! += 600_000
    expect(fromDashboard(reply, received)?.series.at(-1)?.t).toBe(1_789_943_695)
  })

  it('preserves elapsed intervals when the browser clock differs or changes', () => {
    const first = fromDashboard(dashboard(), received)!.series
    const shifted = fromDashboard(dashboard(), received - 86_400_000)!.series
    expect(shifted[1].t - shifted[0].t).toBe(5)
    expect(first[1].t - shifted[1].t).toBe(86_400)
    expect(shifted.map(point => [point.rx, point.tx])).toEqual(first.map(point => [point.rx, point.tx]))
  })

  it('supports older agents without an observation stamp using the last sample as its anchor', () => {
    const reply = dashboard()
    delete reply.observedAt
    expect(fromDashboard(reply, received)?.series.map(point => point.t)).toEqual([1_789_944_292, 1_789_944_297])
    delete reply.sampledAt
    expect(fromDashboard(reply, received)?.series.at(-1)?.t).toBe(1_789_944_297)
  })

  it('keeps unread or unstamped data distinct from valid zero measurements', () => {
    const reply = dashboard()
    reply.read = false
    expect(fromDashboard(reply, received)).toBeNull()
    reply.read = true
    reply.overview!.read = false
    expect(fromDashboard(reply, received)).toBeNull()
    reply.overview!.read = true
    delete reply.observedAt
    delete reply.sampledAt
    reply.overview!.t = NaN
    expect(fromDashboard(reply, received)?.series).toEqual([])
  })

  it('the UI fixture uses five-second monotonic millisecond samples like the real router', () => {
    const reply = answers['bm.agent dashboard']({}, { now: () => 1000, store: {}, scenario: 'normal' }) as DashboardReply
    const series = reply.series!
    expect(series).toHaveLength(60)
    expect(series[1].t - series[0].t).toBe(5000)
    expect(reply.observedAt).toBe(reply.sampledAt)
    expect(reply.sampledAt).toBe(3_600_000)
    expect(reply.watchedUntil! - reply.observedAt!).toBe(60_000)
    const converted = fromDashboard(reply, received)!.series
    expect(converted.at(-1)!.t - converted[0].t).toBe(295)
  })
})
