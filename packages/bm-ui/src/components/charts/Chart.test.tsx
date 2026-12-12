import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { Bars, colourVar, TimeSeries } from './Chart'

const DATA = [
  { t: 1726740000, rx: 1_000_000, tx: 250_000 },
  { t: 1726740005, rx: 2_000_000, tx: null }
]

function chart(read = true) {
  return (
    <TimeSeries
      title="Throughput"
      read={read}
      data={read ? DATA : []}
      x="t"
      xLabel="Time"
      series={[
        { key: 'rx', label: 'Received', colour: 'download' },
        { key: 'tx', label: 'Sent', colour: 'upload' }
      ]}
      formatX={(value) => `t${value}`}
      formatY={(value) => `${value / 1000} kbit/s`}
    />
  )
}

describe('Chart wrappers', () => {
  it('carry the same numbers as a table a screen reader can read', () => {
    render(chart())
    const table = screen.getByRole('table', { name: 'Throughput' })
    expect(table).toHaveClass('sr-only')
    const rows = within(table).getAllByRole('row')
    expect(rows[0]).toHaveTextContent('TimeReceivedSent')
    expect(rows[1]).toHaveTextContent('t17267400001000 kbit/s250 kbit/s')
    expect(rows[2]).toHaveTextContent('t17267400052000 kbit/s-')
  })

  it('draw numbers the router did not read as not read - no line at zero, no table', () => {
    render(chart(false))
    expect(screen.getByText('Not read - the current state is unavailable.')).toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('name every series beside its colour, and take the colour from a token', () => {
    render(
      <Bars
        title="Rules per band"
        data={[{ band: 'direct', rules: 412 }]}
        x="band"
        xLabel="Band"
        series={[{ key: 'rules', label: 'Rules', colour: 'disk' }]}
        formatX={String}
        formatY={String}
      />
    )
    expect(screen.getAllByText('Rules').length).toBeGreaterThan(0)
    expect(colourVar('download')).toBe('var(--metric-download)')
    expect(colourVar('chart-2')).toBe('var(--chart-2)')
  })
})
