import { Shield, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'

import { keepChanges, undoChanges, useGuardPoll, useGuardView, type GuardView } from '../app/guard'
import { t } from '../i18n/t'
import { cn } from '../lib/utils'
import { Confirm } from './Confirm'
import { Countdown } from './Countdown'
import { Button } from './ui/button'

/** What the bar says once, to a screen reader, when the guard's state changes - never every second. */
function announcement(view: GuardView): string {
  switch (view.status) {
    case 'armed':
      return t('A change is waiting to be confirmed')
    case 'expiring':
      return t('Less than 30 seconds are left to keep the change.')
    case 'expired':
      return t('The countdown has run out')
    default:
      return ''
  }
}

/**
 * The commit-confirm countdown, drawn (the UI contract principle 4, §6
 * `GuardBar`). Idle, it is one quiet line; armed, it is the loudest thing on
 * the screen and takes a row of its own on a narrow one. Everything it shows
 * comes from `view`, so the gallery can draw every state without a router.
 */
export function GuardBarView({
  view,
  onKeep,
  onUndo,
  error = null,
  busy = false,
  className
}: {
  view: GuardView
  onKeep: () => void
  onUndo: () => Promise<void> | void
  error?: string | null
  busy?: boolean
  className?: string
}) {
  const live = (
    <p className="sr-only" aria-live="polite">
      {announcement(view)}
    </p>
  )

  if (view.status === 'unknown' || view.status === 'idle' || view.status === 'silent') {
    const silent = view.status === 'silent'
    const Icon = view.status === 'idle' ? ShieldCheck : silent ? ShieldQuestion : Shield
    const text =
      view.status === 'idle'
        ? t('No change waiting to be confirmed')
        : silent
          ? t('The countdown could not be read.')
          : t('Checking for a change waiting to be confirmed…')
    return (
      <div data-guard={view.status} className={cn('flex min-w-0 flex-1 items-center gap-2 text-sm', silent ? 'text-warn-text' : 'text-muted-foreground', className)}>
        <Icon aria-hidden="true" className="size-4 shrink-0" />
        <span className="truncate max-sm:sr-only" title={silent && view.stale ? view.stale : undefined}>
          {text}
        </span>
        {silent && view.stale && <span className="sr-only">{view.stale}</span>}
        {live}
      </div>
    )
  }

  const expiring = view.status === 'expiring'
  const expired = view.status === 'expired'
  return (
    <section
      aria-label={t('A change is waiting to be confirmed')}
      data-guard={view.status}
      className={cn(
        'order-first flex min-w-0 basis-full flex-wrap items-center gap-x-3 gap-y-1 rounded-md border px-3 py-1.5 lg:order-none lg:basis-0 lg:flex-1',
        expiring || expired ? 'border-destructive/40 bg-destructive/10' : 'border-warning/40 bg-warning/10',
        className
      )}
    >
      <ShieldAlert aria-hidden="true" className={cn('size-5 shrink-0', expiring || expired ? 'text-bad-text' : 'text-warn-text')} />
      {!expired && <Countdown seconds={view.remaining} className={cn('text-3xl leading-none', expiring && 'text-bad-text')} />}
      <div className="min-w-0 flex-1 basis-48">
        <p className="text-sm font-medium">{expired ? t('The countdown has run out') : t('A change is waiting to be confirmed')}</p>
        <p className="text-xs text-muted-foreground">
          {expired
            ? t('This router is putting its configuration back now. It will be a moment.')
            : t('The router puts its configuration back when the countdown ends, unless somebody keeps the change.')}
          {view.snapshot && (
            <>
              {' '}
              <span translate="no" className="font-mono">
                {view.reason ? t('Snapshot %s: %s', view.snapshot, view.reason) : t('Snapshot %s', view.snapshot)}
              </span>
            </>
          )}
        </p>
        {error && <p className="text-xs text-bad-text">{error}</p>}
        {view.stale && <p className="text-xs text-warn-text">{t('The last check did not get an answer: %s', view.stale)}</p>}
      </div>
      {!expired && (
        <div className="flex flex-wrap gap-2">
          <Button type="button" onClick={onKeep} disabled={busy}>
            {t('Keep these changes')}
          </Button>
          <Confirm
            trigger={
              <Button type="button" variant="outline" disabled={busy}>
                {t('Undo now')}
              </Button>
            }
            title={t('Put the configuration back now?')}
            consequence={t(
              'The router goes back to the snapshot taken when the countdown started. Everything changed since then is undone, and the services it touched reload.'
            )}
            verb={t('Undo now')}
            onConfirm={onUndo}
          />
        </div>
      )}
      {live}
    </section>
  )
}

/** The bar with its router behind it: the five-second poll, and Keep/Undo as calls. */
export function GuardBar({ className }: { className?: string }) {
  useGuardPoll()
  const view = useGuardView()
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function keep() {
    setBusy(true)
    setError(null)
    const ran = await keepChanges()
    setBusy(false)
    if (ran.status === 'done') toast.success(t('Kept. The countdown has been cancelled.'))
    else setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
  }

  async function undo() {
    setError(null)
    const ran = await undoChanges()
    if (ran.status === 'done') toast(t('Put back. The router is reloading now.'))
    else setError(ran.status === 'refused' ? ran.refusal.sentence : ran.error)
  }

  return <GuardBarView view={view} onKeep={() => void keep()} onUndo={undo} error={error} busy={busy} className={className} />
}
