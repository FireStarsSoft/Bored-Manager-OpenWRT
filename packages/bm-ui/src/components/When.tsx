import { formatAgo, formatWhen } from '../lib/format'

/**
 * A time on the router as how long ago it was, with the date and time itself
 * on hover and, for a screen reader, spoken after it (the UI contract). `at` and
 * `now` are router epoch seconds - `now` is `routerNow(info)`, never the
 * browser's clock (`src/lib/format.ts` says why).
 */
export function When({ at, now }: { at: number; now: number }) {
  if (!Number.isFinite(at) || at <= 0) return <span>-</span>
  const absolute = formatWhen(at)
  return (
    <time dateTime={new Date(at * 1000).toISOString()} title={absolute} className="tabular-nums">
      {formatAgo(at, now)}
      <span className="sr-only"> ({absolute})</span>
    </time>
  )
}
