/**
 * The Recharts half of `Chart.tsx`, in its own lazy chunk (Recharts and its
 * d3 pieces are `manualChunks: recharts` in `vite.ui.config.ts`). Colours are
 * the series tokens through `colourVar()`; the axes and the grid are the
 * page's own muted tokens; nothing animates (`Chart.tsx` says why). The
 * legend, the title and the hidden table are the frame's. Recharts' own
 * accessibility layer is off: it makes the drawing a focusable
 * role="application", and the frame hides the drawing from assistive
 * technology and gives its numbers as that table instead (T82).
 */
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'

import { colourVar, type PlotProps, type Series } from './Chart'

const AXIS_TICK = { fontSize: 11, fill: 'var(--muted-foreground)' }
const GRID = 'var(--border)'

type TipEntry = { dataKey?: unknown; value?: unknown }

function Tip({
  active,
  label,
  payload,
  series,
  formatX,
  formatY
}: {
  active?: boolean
  label?: unknown
  payload?: readonly TipEntry[]
  series: readonly Series[]
  formatX: PlotProps['formatX']
  formatY: PlotProps['formatY']
}) {
  if (!active || !payload?.length) return null
  return (
    <div className="rounded-md border bg-popover text-xs text-popover-foreground shadow-md">
      <p className="border-b px-2.5 py-1.5 font-medium">{formatX((label as string | number | null) ?? null)}</p>
      <ul className="flex flex-col gap-1 px-2.5 py-1.5">
        {series.map((one) => {
          const entry = payload.find((p) => p.dataKey === one.key)
          if (!entry || typeof entry.value !== 'number') return null
          return (
            <li key={one.key} className="flex items-center justify-between gap-6">
              <span className="flex items-center gap-1.5 text-muted-foreground">
                <span aria-hidden="true" className="h-[3px] w-3.5 rounded-full" style={{ background: colourVar(one.colour) }} />
                {one.label}
              </span>
              <span className="font-medium tabular-nums">{formatY(entry.value)}</span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

/** A number over time: `x` holds epoch seconds, laid out as real time so labels do not jump. */
/**
 * Ticks on whole minutes for a time axis in epoch seconds (T77): left to
 * itself Recharts picks a tick every 20 or 30 s across five minutes, and a
 * clock that shows minutes then prints each one twice. The step grows with
 * the span, so an hour is marked every ten minutes rather than sixty times.
 */
export function timeTicks(values: readonly number[]): number[] | undefined {
  if (values.length < 2) return undefined
  const low = Math.min(...values)
  const high = Math.max(...values)
  const span = high - low
  const step = [60, 120, 300, 600, 900, 1800, 3600].find((one) => span / one <= 6) ?? 7200
  const ticks: number[] = []
  for (let tick = Math.ceil(low / step) * step; tick <= high; tick += step) ticks.push(tick)
  return ticks.length ? ticks : undefined
}

export function TimeSeriesPlot({ data, series, x, formatX, formatY }: PlotProps) {
  const ticks = timeTicks(data.map((row) => row[x]).filter((value): value is number => typeof value === 'number'))
  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={[...data]} accessibilityLayer={false} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
        <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={false} />
        <XAxis
          dataKey={x}
          type="number"
          scale="time"
          domain={['dataMin', 'dataMax']}
          ticks={ticks}
          tick={AXIS_TICK}
          tickFormatter={(value: number) => formatX(value)}
          stroke={GRID}
          minTickGap={24}
        />
        <YAxis tick={AXIS_TICK} tickFormatter={(value: number) => formatY(value)} stroke={GRID} width={64} allowDecimals={false} />
        <Tooltip content={(props) => <Tip {...(props as object)} series={series} formatX={formatX} formatY={formatY} />} />
        {series.map((one) => (
          <Area
            key={one.key}
            type="monotone"
            dataKey={one.key}
            name={one.label}
            stroke={colourVar(one.colour)}
            fill={colourVar(one.colour)}
            fillOpacity={0.15}
            strokeWidth={1.5}
            dot={false}
            connectNulls={false}
            isAnimationActive={false}
          />
        ))}
      </AreaChart>
    </ResponsiveContainer>
  )
}

/** One bar per category, split by series and stacked - sessions of each pool by state. */
export function StackedBarsPlot({ data, series, x, formatX, formatY }: PlotProps) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={[...data]} accessibilityLayer={false} layout="vertical" margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
        <CartesianGrid stroke={GRID} strokeDasharray="3 3" horizontal={false} />
        <XAxis type="number" tick={AXIS_TICK} tickFormatter={(value: number) => formatY(value)} stroke={GRID} allowDecimals={false} />
        <YAxis type="category" dataKey={x} tick={AXIS_TICK} tickFormatter={(value: string) => formatX(value)} stroke={GRID} width={96} />
        <Tooltip content={(props) => <Tip {...(props as object)} series={series} formatX={formatX} formatY={formatY} />} cursor={{ fill: 'var(--accent)' }} />
        {series.map((one) => (
          <Bar key={one.key} dataKey={one.key} name={one.label} stackId="stack" fill={colourVar(one.colour)} isAnimationActive={false} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  )
}

/** One bar per category, one series - rules per band. */
export function BarsPlot({ data, series, x, formatX, formatY }: PlotProps) {
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={[...data]} accessibilityLayer={false} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
        <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={false} />
        <XAxis dataKey={x} tick={AXIS_TICK} tickFormatter={(value: string) => formatX(value)} stroke={GRID} interval="preserveStartEnd" />
        <YAxis tick={AXIS_TICK} tickFormatter={(value: number) => formatY(value)} stroke={GRID} width={56} allowDecimals={false} />
        <Tooltip content={(props) => <Tip {...(props as object)} series={series} formatX={formatX} formatY={formatY} />} cursor={{ fill: 'var(--accent)' }} />
        {series.map((one) => (
          <Bar key={one.key} dataKey={one.key} name={one.label} fill={colourVar(one.colour)} radius={[3, 3, 0, 0]} isAnimationActive={false} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  )
}
