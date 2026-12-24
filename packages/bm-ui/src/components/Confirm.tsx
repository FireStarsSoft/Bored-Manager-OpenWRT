import { useState } from 'react'

import { t } from '../i18n/t'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger
} from './ui/alert-dialog'
import { Button } from './ui/button'

type ConfirmBase = {
  /** The question, short: "Stop every session in pool-a?" */
  title: string
  /**
   * What happens, named concretely - the thing and the count, and who loses
   * what: "Stops all 512 sessions. Anybody using them loses their
   * connection." Required by this type on purpose: there is no generic "Are
   * you sure?" in these pages (the UI contract).
   */
  consequence: string
  /** The confirming button's own words - the verb again ("Stop all"), never "OK". */
  verb: string
  /**
   * Runs when the verb is pressed; the dialog stays open, busy, until it
   * settles, and closes then - unless it answers `false`, which keeps it open
   * so the failure can be said inside it, next to the button that failed.
   */
  onConfirm: () => unknown | Promise<unknown>
  /** The verb waits - for a dry run to answer, say - while this is true. */
  verbDisabled?: boolean
  /** A change that removes or stops something (the default) draws the verb as destructive. */
  destructive?: boolean
  /** Extra content between the consequence and the buttons - a list of what a dry run found. */
  children?: React.ReactNode
}

/** Opened by its own control - a button that names the action ("Remove 34 rules"). */
type Triggered = { trigger: React.ReactElement; open?: never; onOpenChange?: never; returnFocus?: never }

/**
 * Opened by the page: from a menu item, or as the second step after a dry
 * run. The page owns `open`, and names the control focus goes back to when it
 * closes - the menu item that opened it is gone by then.
 */
type Controlled = {
  trigger?: never
  open: boolean
  onOpenChange: (open: boolean) => void
  returnFocus?: React.RefObject<HTMLElement | null>
}

export type ConfirmProps = ConfirmBase & (Triggered | Controlled)

/**
 * The one confirmation dialog these pages have. Radix's alert dialog: focus
 * moves in and is trapped, Escape and the cancel button close it, and focus
 * returns to the trigger. Cancel is where focus starts, so an Enter pressed
 * by habit never removes anything.
 */
export function Confirm({
  trigger,
  open,
  onOpenChange,
  returnFocus,
  title,
  consequence,
  verb,
  onConfirm,
  verbDisabled = false,
  destructive = true,
  children
}: ConfirmProps) {
  const [ownOpen, setOwnOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const controlled = open !== undefined
  const isOpen = controlled ? open : ownOpen

  function setOpen(next: boolean) {
    if (controlled) onOpenChange?.(next)
    else setOwnOpen(next)
  }

  async function confirm() {
    setBusy(true)
    let keep = false
    try {
      keep = (await onConfirm()) === false
    } finally {
      setBusy(false)
      if (!keep) setOpen(false)
    }
  }

  return (
    <AlertDialog open={isOpen} onOpenChange={(next) => (busy ? undefined : setOpen(next))}>
      {trigger && <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>}
      <AlertDialogContent
        onCloseAutoFocus={
          returnFocus
            ? (event) => {
                event.preventDefault()
                returnFocus.current?.focus()
              }
            : undefined
        }
      >
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{consequence}</AlertDialogDescription>
        </AlertDialogHeader>
        {children}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t('Cancel')}</AlertDialogCancel>
          <Button
            type="button"
            variant={destructive ? 'destructive' : 'default'}
            disabled={busy || verbDisabled}
            aria-busy={busy || undefined}
            onClick={() => void confirm()}
          >
            {busy ? t('Working…') : verb}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
