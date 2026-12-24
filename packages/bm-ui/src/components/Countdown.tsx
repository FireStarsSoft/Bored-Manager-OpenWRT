import { formatClock } from '../lib/format'
import { cn } from '../lib/utils'

/**
 * A number of seconds as a clock face - `04:32`, `1:04:32` past an hour - in
 * tabular figures, so the digits never shift sideways as they change
 * (the UI contract). A `timer` that is NOT announced every second: whoever
 * shows it says what the countdown is about once, in words, when that
 * changes (the guard bar does). It ticks without animation (§7).
 */
export function Countdown({ seconds, className }: { seconds: number; className?: string }) {
  return (
    <span role="timer" aria-live="off" className={cn('font-semibold tabular-nums', className)}>
      {formatClock(seconds)}
    </span>
  )
}
