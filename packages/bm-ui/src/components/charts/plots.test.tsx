import { render } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

/**
 * jsdom has no layout, so a real Recharts draws nothing here; the shapes are
 * recorded instead, which is what these assertions are about - the props the
 * plots hand Recharts, not the pixels it would make of them.
 */
const drawn: Array<{ shape: string; props: Record<string, unknown> }> = []

vi.mock('recharts', () => {
  const record = (shape: string) => (props: Record<string, unknown>) => {
    drawn.push({ shape, props })
    return null
  }
  const pass = ({ children }: { children?: React.ReactNode }) => <>{children}</>
  const chart = (shape: string) => ({ children, ...props }: { children?: React.ReactNode } & Record<string, unknown>) => {
    drawn.push({ shape, props })
    return <>{children}</>
  }
  return {
    ResponsiveContainer: pass,
    AreaChart: chart('AreaChart'),
    BarChart: chart('BarChart'),
    Area: record('Area'),
    Bar: record('Bar'),
    CartesianGrid: record('CartesianGrid'),
    XAxis: record('XAxis'),
    YAxis: record('YAxis'),
    Tooltip: record('Tooltip')
  }
})

const { BarsPlot, StackedBarsPlot, TimeSeriesPlot } = await import('./plots')

const props = {
  data: [{ t: 1, pool: 'pool-a', rx: 5, up: 3 }],
  x: 't',
  formatX: String,
  formatY: String
}

/** Draws the three plots once and answers the shapes they handed Recharts. */
function shapesOfAll() {
  drawn.length = 0
  render(
    <>
      <TimeSeriesPlot {...props} series={[{ key: 'rx', label: 'Received', colour: 'download' }]} />
      <StackedBarsPlot {...props} x="pool" series={[{ key: 'up', label: 'up', colour: 'download' }]} />
      <BarsPlot {...props} x="pool" series={[{ key: 'up', label: 'up', colour: 'disk' }]} />
    </>
  )
  return drawn.filter((one) => one.shape === 'Area' || one.shape === 'Bar')
}

describe('the plots', () => {
  it('keep the drawing out of the tab order - it is hidden from assistive technology, and its numbers are the frame’s table', () => {
    shapesOfAll()
    const charts = drawn.filter((one) => one.shape === 'AreaChart' || one.shape === 'BarChart')
    expect(charts.map((one) => one.shape)).toEqual(['AreaChart', 'BarChart', 'BarChart'])
    for (const one of charts) expect(one.props.accessibilityLayer).toBe(false)
  })

  it('never animate - not as the page loads, not when the numbers change', () => {
    const shapes = shapesOfAll()
    expect(shapes.map((one) => one.shape)).toEqual(['Area', 'Bar', 'Bar'])
    for (const one of shapes) expect(one.props.isAnimationActive).toBe(false)
  })

  it('draw every series in its token, never a literal colour', () => {
    const shapes = shapesOfAll()
    expect(shapes.map((one) => one.props.fill)).toEqual(['var(--metric-download)', 'var(--metric-download)', 'var(--metric-disk)'])
  })
})
