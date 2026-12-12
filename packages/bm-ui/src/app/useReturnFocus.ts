import { useCallback, useState } from 'react'

/** A dialog, a menu or a picker's list: somewhere the focus goes for a while and comes back from. */
const OVERLAY = '[role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"], [data-radix-popper-content-wrapper]'

/**
 * The last element focused outside every overlay. A sheet opened from a menu
 * item can mount before the menu has handed the focus back to its button -
 * the menu item is gone and the focus is on the page - and this is what the
 * button was.
 */
let lastOutside: HTMLElement | null = null
if (typeof document !== 'undefined') {
  document.addEventListener(
    'focusin',
    (event) => {
      if (event.target instanceof HTMLElement && !event.target.closest(OVERLAY)) lastOutside = event.target
    },
    true
  )
}

/**
 * What a dialog or sheet gives the focus back to when it closes (the UI contract:
 * dialogs trap focus and restore it). Radix gives it back only to a
 * `DialogTrigger`, and these pages open theirs from state - a button, a row,
 * or a menu item whose menu has gone by the time the sheet closes - so without
 * this the focus lands on the page itself and a keyboard user starts again
 * from the top (T82's keyboard pass).
 *
 * The opener is read when the dialog first renders, which is why a dialog
 * using this is mounted only while it is open: the focused element; the
 * button that opened the menu, when that is a menu item; or the last element
 * focused outside any overlay, when the focus is on the page itself. Pass the
 * result to `onCloseAutoFocus`.
 */
export function useReturnFocus(): (event: Event) => void {
  const [opener] = useState(openerOfFocus)
  return useCallback(
    (event: Event) => {
      event.preventDefault()
      if (opener?.isConnected) opener.focus()
    },
    [opener]
  )
}

function openerOfFocus(): HTMLElement | null {
  if (typeof document === 'undefined') return null
  const active = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null
  if (active) {
    const menu = active.closest('[role="menu"]')
    const labelledBy = menu?.getAttribute('aria-labelledby')
    const trigger = labelledBy ? document.getElementById(labelledBy) : null
    if (trigger) return trigger
    if (!active.closest(OVERLAY)) return active
  }
  return lastOutside?.isConnected ? lastOutside : null
}
