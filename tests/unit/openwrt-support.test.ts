import { describe, expect, it } from 'vitest'
import { supportView } from '../../openwrt/main/capacity/support'
import { normalizeCapacity } from '../../openwrt/main/capacity'
import type { RawCapacity } from '../../openwrt/main/agent'
import { bindingCapability } from '../helpers/wanbind'

const metric = (limit: number, value: number) => ({ limit, configured: value, active: value, knownConfigured: value, knownActive: value, configuredRead: true, activeRead: true })
const report = (): NonNullable<RawCapacity['support']> => ({ profile: 'router-500-wan-1000-lan-ip', scope: 'router', policy: 'warning', state: 'exceeded', read: true, wan: metric(500, 501), lan: metric(1000, 1001), auditing: null, reason: 'Over the support target; changes remain available.' })

describe('app support reporting', () => {
  it('renders additive data without truncation or recomputing hardware capacity', () => {
    expect(supportView(report())).toMatchObject({ state: 'exceeded', attention: true, wanConfigured: 501, lanConfigured: 1001, lanActive: 1001 })
    const view = normalizeCapacity({ ok: true, support: report() }, Date.now(), bindingCapability())
    expect(view.support).toMatchObject({ state: 'exceeded', lanActive: 1001, wanActive: 501 })
  })
  it('keeps older-agent and partial reads unknown, including cached numbers', () => {
    expect(supportView()).toMatchObject({ state: 'unknown', wanConfigured: null, lanActive: null })
    const raw = report()
    raw.wan.activeRead = false; raw.lan.configuredRead = false
    expect(supportView(raw)).toMatchObject({ wanActive: null, lanConfigured: null, wanConfigured: 501 })
  })
})
