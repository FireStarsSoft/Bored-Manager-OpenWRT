import { lazy, Suspense } from 'react'

import { t } from '../../i18n/t'
import { cn } from '../../lib/utils'
import { Skeleton } from '../ui/skeleton'

/**
 * The three chart shapes these pages draw (the UI contract `Chart` wrappers):
 * `TimeSeries` (a number over time - throughput), `StackedBars` (a set split
 * by state - sessions per pool), `Bars` (one number per member of a set -
 * rules per band). The frame is here, in the entry chunk; Recharts and the
 * plots are one lazy chunk that loads the first time a chart is on screen
 * (design §6b: uhttpd sends it uncompressed, so no page pays for it before
 * it draws one).
 *
 * Every chart carries: a title; each series' label beside its colour (never
 * the colour alone); the same numbers as a visually hidden table, for a
 * screen reader; "not read" when the router did not read the numbers - never
 * a line lying at zero (§2); and no motion at all (§7). A chart drawing itself
 * in as the page loads explains no change of state, and one that moves every
 * time a five-second poll lands is noise on a monitor - the desktop app turns
 * Recharts' animation off for the same reason - so reduced motion is simply
 * what every visitor gets.
 */

export type SeriesColour = 'download' | 'upload' | 'net' | 'cpu' | 'mem' | 'disk' | 'gpu' | 'chart-1' | 'chart-2' | 'chart-3' | 'chart-4' | 'chart-5'

export type Series = { key: string; label: string; colour: SeriesColour }

/**
 * A series colour as its token in `tokens.css` - never a literal. The raw
 * token, not Tailwind's `--color-*` alias: `@theme inline` resolves those into
 * the utilities and emits no variable a style attribute could read.
 */
export function colourVar(colour: SeriesColour): string {
  return colour.startsWith('chart-') ? `var(--${colour})` : `var(--metric-${colour})`
}

export type Row = { readonly [key: string]: string | number | null }

export type PlotProps = {
  data: readonly Row[]
  series: readonly Series[]
  /** The key of the category or time column. */
  x: string
  formatX: (value: string | number | null) => string
  formatY: (value: number) => string
}

const plots = () => import('./plots')
const TimeSeriesPlot = lazy(() => plots().then((m) => ({ default: m.TimeSeriesPlot })))
const StackedBarsPlot = lazy(() => plots().then((m) => ({ default: m.StackedBarsPlot })))
const BarsPlot = lazy(() => plots().then((m) => ({ default: m.BarsPlot })))

type ChartProps = PlotProps & {
  title: string
  /** One sentence under the title - what the numbers are and where they come from. */
  sentence?: string
  /** False when the router did not read these numbers: drawn as "not read", never as zero. */
  read?: boolean
  /** The hidden table's heading for the x column. */
  xLabel: string
  className?: string
}

function ChartFrame({ kind, props }: { kind: 'time' | 'stacked' | 'bars'; props: ChartProps }) {
  const { title, sentence, read = true, xLabel, className, ...plot } = props
  const Plot = kind === 'time' ? TimeSeriesPlot : kind === 'stacked' ? StackedBarsPlot : BarsPlot
  const empty = read && plot.data.length === 0
  return (
    <figure className={cn('flex min-w-0 flex-col gap-2 rounded-lg border bg-card p-3 text-card-foreground md:p-4', className)}>
      <figcaption className="flex flex-col gap-0.5">
        <span className="text-lg font-semibold">{title}</span>
        {sentence && <span className="text-sm text-muted-foreground">{sentence}</span>}
      </figcaption>
      {!read ? (
        <p className="flex h-48 items-center justify-center text-sm text-muted-foreground">{t('Not read - the current state is unavailable.')}</p>
      ) : empty ? (
        <p className="flex h-48 items-center justify-center text-sm text-muted-foreground">{t('No numbers to draw yet.')}</p>
      ) : (
        <div aria-hidden="true" className="h-48 w-full min-w-0">
          <Suspense fallback={<Skeleton className="h-full w-full" />}>
            <Plot {...plot} />
          </Suspense>
        </div>
      )}
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs" aria-hidden="true">
        {plot.series.map((one) => (
          <li key={one.key} className="flex items-center gap-1.5">
            <span className="h-2 w-3 rounded-sm" style={{ background: colourVar(one.colour) }} />
            {one.label}
          </li>
        ))}
      </ul>
      {read && plot.data.length > 0 && (
        <table className="sr-only">
          <caption>{title}</caption>
          <thead>
            <tr>
              <th scope="col">{xLabel}</th>
              {plot.series.map((one) => (
                <th key={one.key} scope="col">
                  {one.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {plot.data.map((row, i) => (
              <tr key={i}>
                <th scope="row">{plot.formatX(row[plot.x] ?? null)}</th>
                {plot.series.map((one) => {
                  const value = row[one.key]
                  return <td key={one.key}>{typeof value === 'number' ? plot.formatY(value) : '-'}</td>
                })}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </figure>
  )
}

export function TimeSeries(props: ChartProps) {
  return <ChartFrame kind="time" props={props} />
}

export function StackedBars(props: ChartProps) {
  return <ChartFrame kind="stacked" props={props} />
}

export function Bars(props: ChartProps) {
  return <ChartFrame kind="bars" props={props} />
}
