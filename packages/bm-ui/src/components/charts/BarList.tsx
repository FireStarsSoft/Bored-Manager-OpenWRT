import { t } from '../../i18n/t'
import { cn } from '../../lib/utils'
import { colourVar, type SeriesColour } from './Chart'

export type BarListRow = { key: string; label: string; value: number; colour?: SeriesColour }

/**
 * A count per category, as rows (T77): the category in words, a bar as long
 * as its share of the largest, and the number. For categories whose names are
 * phrases - "held - its WAN is down" - which no chart axis sets legibly at
 * 360 px; the words wrap, the bar never needs a legend, and a screen reader
 * reads a list of "label, number" without the hidden table a plot needs.
 * `hideZero` leaves out the categories nobody is in and says how many.
 */
export function BarList({
  title,
  sentence,
  read = true,
  rows,
  colour = 'chart-1',
  format,
  empty,
  hideZero = false,
  className
}: {
  title: string
  sentence?: string
  read?: boolean
  rows: readonly BarListRow[]
  colour?: SeriesColour
  format: (value: number) => string
  empty: string
  hideZero?: boolean
  className?: string
}) {
  const shown = hideZero ? rows.filter((row) => row.value > 0) : rows
  const hidden = rows.length - shown.length
  const max = Math.max(1, ...shown.map((row) => row.value))
  return (
    <figure className={cn('flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4', className)}>
      <figcaption className="flex flex-col gap-0.5">
        <span className="text-lg font-semibold">{title}</span>
        {sentence && <span className="text-sm text-muted-foreground">{sentence}</span>}
      </figcaption>
      {!read ? (
        <p className="text-sm text-muted-foreground">{t('Not read - the current state is unavailable.')}</p>
      ) : shown.length === 0 ? (
        <p className="text-sm text-muted-foreground">{empty}</p>
      ) : (
        <ul className="flex flex-col gap-2.5">
          {shown.map((row) => (
            <li key={row.key} className="flex flex-col gap-1">
              <div className="flex items-baseline justify-between gap-3 text-sm">
                <span className="min-w-0 break-words">{row.label}</span>
                <span className="shrink-0 font-medium tabular-nums">{format(row.value)}</span>
              </div>
              <div aria-hidden="true" className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                <div className="h-full rounded-full" style={{ width: `${(row.value / max) * 100}%`, background: colourVar(row.colour ?? colour) }} />
              </div>
            </li>
          ))}
        </ul>
      )}
      {read && hidden > 0 && shown.length > 0 && <p className="text-xs text-muted-foreground">{t('%d other state(s): none.', hidden)}</p>}
    </figure>
  )
}
