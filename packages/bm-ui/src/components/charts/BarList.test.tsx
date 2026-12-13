import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { BarList } from './BarList'
import { timeTicks } from './plots'

const rows = [
  { key: 'bound', label: 'on its WAN', value: 10 },
  { key: 'held', label: 'held - its WAN is down', value: 1 },
  { key: 'stranded', label: 'moved off its LAN', value: 0 }
]

describe('BarList', () => {
  it('says each category in words with its count, and leaves out the empty ones when asked, saying how many', () => {
    render(<BarList title="Bindings by state" rows={rows} format={String} empty="None." hideZero />)
    const items = within(screen.getByRole('list')).getAllByRole('listitem')
    expect(items.map((one) => one.textContent)).toEqual(['on its WAN10', 'held - its WAN is down1'])
    expect(screen.getByText('1 other state(s): none.')).toBeVisible()
  })

  it('says the numbers were not read, never a row of zeros, when the daemon did not answer', () => {
    render(<BarList title="Sessions by state" read={false} rows={rows} format={String} empty="None." />)
    expect(screen.getByText('Not read - the current state is unavailable.')).toBeVisible()
    expect(screen.queryByRole('list')).toBeNull()
  })
})

describe('timeTicks()', () => {
  it('ticks five minutes once a minute, on the minute, so a clock never prints one minute twice', () => {
    const start = 1_789_800_010
    const values = Array.from({ length: 60 }, (_, i) => start + i * 5)
    const ticks = timeTicks(values) ?? []
    expect(ticks.length).toBeGreaterThanOrEqual(4)
    expect(ticks.every((tick) => tick % 60 === 0)).toBe(true)
    expect(new Set(ticks.map((tick) => Math.floor(tick / 60))).size).toBe(ticks.length)
  })

  it('widens the step for an hour, rather than sixty ticks', () => {
    const ticks = timeTicks([0, 3600]) ?? []
    expect(ticks.length).toBeLessThanOrEqual(7)
  })
})
