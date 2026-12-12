import { CircleAlert, Inbox, RotateCw } from 'lucide-react'

import { t } from '../i18n/t'
import { cn } from '../lib/utils'
import { Button } from './ui/button'
import { Skeleton } from './ui/skeleton'

/**
 * The three states every collection view has besides its rows (the UI contract):
 * nothing there yet, being asked for, and a
 * failure. Each says what it is about in a sentence, so none of them is ever
 * a blank area the reader has to interpret.
 */

/** Nothing to show - what would fill it, and the action that would. */
export function Empty({
  title,
  sentence,
  action,
  className
}: {
  title: React.ReactNode
  sentence?: React.ReactNode
  action?: React.ReactNode
  className?: string
}) {
  return (
    <div className={cn('flex flex-col items-center gap-2 px-4 py-8 text-center', className)}>
      <Inbox aria-hidden="true" className="size-5 text-muted-foreground" />
      <p className="font-medium">{title}</p>
      {sentence && <p className="max-w-prose text-sm text-muted-foreground">{sentence}</p>}
      {action && <div className="mt-1">{action}</div>}
    </div>
  )
}

/**
 * Being asked for. `rows` skeleton lines of the height a real row takes, so
 * the page does not jump when the answer lands; the label is read out once.
 */
export function Loading({ label, rows = 3, className }: { label?: string; rows?: number; className?: string }) {
  return (
    <div role="status" aria-live="polite" className={cn('flex flex-col gap-2 py-2', className)}>
      <span className="sr-only">{label ?? t('Asking the router…')}</span>
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} aria-hidden="true" className="h-8 w-full" />
      ))}
    </div>
  )
}

/**
 * A failure: what failed, in the sentence `describe()` made of it, and the
 * one thing to do about it here - ask again.
 */
export function ErrorState({
  sentence,
  onRetry,
  className
}: {
  sentence: string
  onRetry?: () => void
  className?: string
}) {
  return (
    <div role="alert" className={cn('flex flex-col items-center gap-2 px-4 py-8 text-center', className)}>
      <CircleAlert aria-hidden="true" className="size-5 text-bad-text" />
      <p className="max-w-prose text-sm text-bad-text">{sentence}</p>
      {onRetry && (
        <Button type="button" variant="outline" onClick={onRetry} className="mt-1">
          <RotateCw aria-hidden="true" />
          {t('Try again')}
        </Button>
      )}
    </div>
  )
}
