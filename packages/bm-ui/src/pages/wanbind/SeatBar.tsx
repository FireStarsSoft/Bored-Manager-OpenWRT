import { t } from '../../i18n/t'
import { formatNumber } from '../../lib/format'
import { seatsText } from './words'

/**
 * One instance's seats as a bar (design T79: bound, held and waiting per
 * instance): bound in the success fill, held in the warning fill, waiting in
 * the muted one, against the seats the instance has - or against its clients
 * when it has no limit. The numbers are written under it and spoken as one
 * sentence, so the colours are never the only way to read it (the UI contract).
 */
export function SeatBar({ bound, held, waiting, seats }: { bound: number; held: number; waiting: number; seats: number }) {
  const clients = bound + held + waiting
  const scale = Math.max(1, seats > 0 ? Math.max(seats, clients) : clients)
  const width = (value: number) => `${Math.min(100, (value / scale) * 100)}%`
  const spoken =
    seats < 0
      ? t('%s bound, %s held and %s waiting, with no limit on seats', formatNumber(bound), formatNumber(held), formatNumber(waiting))
      : t('%s bound, %s held and %s waiting, of %s seats', formatNumber(bound), formatNumber(held), formatNumber(waiting), formatNumber(seats))
  return (
    <div className="flex min-w-32 flex-col gap-1">
      <div role="img" aria-label={spoken} className="flex h-2 w-full overflow-hidden rounded-full bg-muted">
        <span className="h-full bg-success" style={{ width: width(bound) }} />
        <span className="h-full bg-warning" style={{ width: width(held) }} />
        <span className="h-full bg-muted-foreground/70" style={{ width: width(waiting) }} />
      </div>
      <span aria-hidden="true" className="text-xs whitespace-nowrap text-muted-foreground tabular-nums">
        {seatsText(bound, seats)}
        {held > 0 && ` · ${t('%s held', formatNumber(held))}`}
        {waiting > 0 && ` · ${t('%s waiting', formatNumber(waiting))}`}
      </span>
    </div>
  )
}
