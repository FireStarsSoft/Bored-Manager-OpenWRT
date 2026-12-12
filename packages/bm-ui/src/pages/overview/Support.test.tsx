import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { CapacityReply } from '@contract/bm-agent.replies.gen'
import { Support } from './Support'
import { CapacityCard } from './Capacity'

const metric = (limit: number, value: number) => ({ limit, configured: value, active: value, knownConfigured: value, knownActive: value, configuredRead: true, activeRead: true })
const report = (): NonNullable<CapacityReply['support']> => ({ profile: 'router-500-wan-1000-lan-ip', scope: 'router', policy: 'warning', state: 'exceeded', read: true, wan: metric(500, 501), lan: metric(1000, 1001), auditing: null, reason: 'Over the support target; changes remain available.' })

describe('router-wide support report', () => {
  it('shows the server warning and untruncated counts inside the actual capacity card', () => {
    render(<CapacityCard answer={{ ok: true, data: { ok: true, support: report() } }} onRecheck={() => {}} />)
    const region = within(screen.getByRole('region', { name: 'Support target: whole router' }))
    expect(region.getByText('Over the support target; changes remain available.')).toBeVisible()
    expect(region.getAllByText('501')).toHaveLength(2)
    expect(region.getAllByText('1001')).toHaveLength(2)
    expect(screen.getByRole('button', { name: 'Re-check' })).toBeEnabled()
  })

  it('never presents cached values as known when the read flags are false', () => {
    const data = report()
    data.state = 'unknown'; data.read = false
    data.wan.activeRead = false; data.lan.configuredRead = false; data.lan.activeRead = false
    render(<Support data={data} />)
    expect(screen.getAllByText('Unknown')).toHaveLength(3)
    expect(screen.queryByText('1001')).not.toBeInTheDocument()
    expect(screen.getByText('501')).toBeVisible()
  })

  it('marks all counts unknown for an older agent without support data', () => {
    render(<Support data={undefined} />)
    expect(screen.getAllByText('Unknown')).toHaveLength(4)
    expect(screen.getByText(/Support counts are unavailable/)).toBeVisible()
    expect(screen.queryByText('0')).not.toBeInTheDocument()
  })
})
