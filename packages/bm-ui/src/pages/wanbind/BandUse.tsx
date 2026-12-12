import type { BandUse, Occupancy } from '@contract/bm-wanbind.records.gen'

import { colourVar } from '../../components/charts/Chart'
import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import { cn } from '../../lib/utils'
import { OTHERS_COLOUR, OURS_COLOUR } from './ruleWords'

type Row = { key: string; name: React.ReactNode; spoken: string; use: BandUse; note?: string }

/**
 * One band as a bar: this package's priorities in the bindings blue, somebody
 * else's in the orange (ruleWords' two colours), the free ones as the track - against the band's
 * own width. The numbers are written beside it and spoken as one sentence, so
 * colour is never the only way to read it (the UI contract, the `SeatBar` rule).
 */
function BandBar({ row }: { row: Row }) {
  const { use } = row
  const free = Math.max(0, use.span - use.ours - use.others)
  const width = (value: number) => `${use.span > 0 ? Math.min(100, (value / use.span) * 100) : 0}%`
  const spoken = t(
    '%s: of %s priorities, %s taken by this package, %s by somebody else, %s free',
    row.spoken,
    formatNumber(use.span),
    formatNumber(use.ours),
    formatNumber(use.others),
    formatNumber(free)
  )
  return (
    <li className="flex flex-col gap-1">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 text-sm">
        <span className="min-w-0 break-words">{row.name}</span>
        <span className="shrink-0 text-xs text-muted-foreground tabular-nums" translate="no">
          {formatNumber(use.base)}–{formatNumber(use.top)}
        </span>
      </div>
      {use.span > 0 ? (
        <>
          <div role="img" aria-label={spoken} className="flex h-2 w-full overflow-hidden rounded-full bg-muted">
            <span className="h-full" style={{ width: width(use.ours), background: colourVar(OURS_COLOUR) }} />
            <span className="h-full" style={{ width: width(use.others), background: colourVar(OTHERS_COLOUR) }} />
          </div>
          <span aria-hidden="true" className="text-xs text-muted-foreground tabular-nums">
            {t('%s of %s taken', formatNumber(use.ours), formatNumber(use.span))}
            {use.others > 0 && ` · ${t('%s by somebody else', formatNumber(use.others))}`}
            {row.note && ` · ${row.note}`}
          </span>
        </>
      ) : (
        <span className="text-xs text-muted-foreground">{t('No usable range - nothing can be numbered here.')}</span>
      )}
    </li>
  )
}

/**
 * How full each band this package numbers in is (design §6b's "band
 * occupancy", T80): the hand-placed bindings', the LAN-local escapes', and
 * each instance's client range - priorities, not rules, because an instance
 * gives every client a priority of its own and stops seating clients when its
 * range runs out. Counted by the router over its whole table (`occupancy` on
 * `rules`); a binder without the count says so rather than drawing a guess.
 */
export function BandUseList({ occupancy, localOff, read, className }: { occupancy: Occupancy | null; localOff: boolean; read: boolean; className?: string }) {
  const rows: Row[] = occupancy
    ? [
        { key: 'direct', name: t('Hand-placed bindings'), spoken: t('Hand-placed bindings'), use: occupancy.direct },
        {
          key: 'local',
          name: t('LAN-local escapes'),
          spoken: t('LAN-local escapes'),
          use: occupancy.local,
          note: localOff ? t('switched off') : undefined
        },
        ...occupancy.instances.map((use) => ({
          key: `instance:${use.id}`,
          name: (
            <>
              {t('Instance')}{' '}
              <span className="font-medium" translate="no">
                {use.id}
              </span>
            </>
          ),
          spoken: t('Instance %s', use.id),
          use
        }))
      ]
    : []
  return (
    <figure className={cn('flex min-w-0 flex-col gap-3 rounded-lg border bg-card p-3 text-card-foreground md:p-4', className)}>
      <figcaption className="flex flex-col gap-0.5">
        <span className="text-lg font-semibold">{t('Priority bands')}</span>
        <span className="text-sm text-muted-foreground">
          {t('Every client and every hand-placed binding takes a priority of its own; when a band is full, the next one waits.')}
        </span>
      </figcaption>
      {!read ? (
        <p className="text-sm text-muted-foreground">{t('Not read - the daemon did not answer.')}</p>
      ) : !occupancy ? (
        <p className="text-sm text-muted-foreground">{t('This bm-wanbind does not count its bands; 2.7.0 does.')}</p>
      ) : (
        <ul className="flex flex-col gap-3">
          {rows.map((row) => (
            <BandBar key={row.key} row={row} />
          ))}
        </ul>
      )}
      {read && occupancy && (
        <p className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-hidden="true">
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2.5 rounded-full" style={{ background: colourVar(OURS_COLOUR) }} />
            {t('this package’s rules')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2.5 rounded-full" style={{ background: colourVar(OTHERS_COLOUR) }} />
            {t('somebody else’s')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2.5 rounded-full bg-muted ring-1 ring-border" />
            {t('free')}
          </span>
        </p>
      )}
    </figure>
  )
}
