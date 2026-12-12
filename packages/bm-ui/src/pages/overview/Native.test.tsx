import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { CapacityReply } from '@contract/bm-agent.replies.gen'
import type { NativeReport } from '@contract/bm-agent.records.gen'
import { Native } from './Native'
import { CapacityCard } from './Capacity'

describe('backend and firmware display', () => {
  it('reports the unsafe firmware in the real capacity card without disabling diagnostics', () => {
    const data = { ok: true, software: { native: { available: false, backend: 'ucode', abi: 0, features: [],
      reason: 'native is disabled', rulesSafe: false, ruleReason: 'Install the matching verified backport.', autoQualified: false } } } as unknown as CapacityReply
    render(<CapacityCard answer={{ ok: true, data }} onRecheck={() => {}} />)
    const region = within(screen.getByRole('region', { name: 'Backend and firmware' }))
    expect(region.getByText('ucode')).toBeVisible()
    expect(region.getByText('Unsafe')).toBeVisible()
    expect(region.getByText('Install the matching verified backport.')).toBeVisible()
    expect(region.getByText('native is disabled')).toBeVisible()
    expect(region.getByText(/Setup and diagnostics remain available/)).toBeVisible()
    expect(screen.getByRole('button', { name: 'Re-check' })).toBeEnabled()
  })

  it('does not infer a selected backend from a legacy availability flag', () => {
    render(<Native data={{ available: true }} />)
    expect(screen.getAllByText('Unknown')).toHaveLength(4)
    expect(screen.queryByText('bmfast')).not.toBeInTheDocument()
  })

  it('shows selected C while keeping qualification separate', () => {
    render(<Native data={{ backend: 'bmfast', autoQualified: false, rulesSafe: true, profile: 'measuring' }} />)
    expect(screen.getByText('bmfast')).toBeVisible()
    expect(screen.getByText('Not qualified')).toBeVisible()
    expect(screen.getByText('Verified')).toBeVisible()
    expect(screen.queryByText(/paused/)).not.toBeInTheDocument()
  })

  it('keeps malformed wire fields unknown without crashing the panel', () => {
    render(<Native data={{ profile: {}, reason: [], ruleReason: {}, rulesSafe: 'yes', autoQualified: 1 } as unknown as NativeReport} />)
    expect(screen.getAllByText('Unknown')).toHaveLength(4)
    expect(screen.queryByText('Verified')).not.toBeInTheDocument()
  })
})
