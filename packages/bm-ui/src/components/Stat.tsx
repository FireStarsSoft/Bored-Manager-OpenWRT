import { ArrowDown, ArrowUp, Minus } from 'lucide-react'

import { t } from '../i18n/t'
import { cn } from '../lib/utils'

export type Delta = { text: string; direction: 'up' | 'down' | 'flat' }

const DELTA_ICON = { up: ArrowUp, down: ArrowDown, flat: Minus } as const

/**
 * One figure, what it counts, and the sentence that qualifies it
 * (the UI contract "numbers first", §6). `notRead` is the daemon not answering,
 * and it is said as that - a dash and a sentence - never as a zero, which
 * would be a reading the router never gave (§2 "nothing pretends to be a
 * reading").
 */
export function Stat({
  label,
  value,
  sentence,
  delta,
  notRead = false,
  className
}: {
  label: string
  value?: React.ReactNode
  sentence?: React.ReactNode
  delta?: Delta
  notRead?: boolean
  className?: string
}) {
  const DeltaIcon = delta ? DELTA_ICON[delta.direction] : null
  return (
    <div role="group" aria-label={label} className={cn('flex min-w-0 flex-col gap-1 rounded-lg border bg-card p-3 text-card-foreground md:p-4', className)}>
      <p className="text-2xl font-semibold tabular-nums">{notRead ? <span aria-hidden="true">-</span> : value}</p>
      <p className="text-sm font-medium">{label}</p>
      {notRead ? (
        <p className="text-sm text-muted-foreground">{t('Not read - the current state is unavailable.')}</p>
      ) : (
        <>
          {sentence && <p className="text-sm text-muted-foreground">{sentence}</p>}
          {delta && DeltaIcon && (
            <p className="flex items-center gap-1 text-xs text-muted-foreground">
              <DeltaIcon aria-hidden="true" className="size-3.5" />
              <span>{delta.text}</span>
            </p>
          )}
        </>
      )}
    </div>
  )
}
