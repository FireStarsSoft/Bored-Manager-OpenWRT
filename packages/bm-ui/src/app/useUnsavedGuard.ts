import { useEffect } from 'react'
import { trackEdits } from './luci'

/**
 * Asks the browser to warn before the page is unloaded - a reload, a closed
 * tab, an address typed over this one - while a form holds edits nobody has
 * written (web-design-guidelines: warn before navigation with unsaved
 * changes). A move inside these pages is not an unload: a link cannot be
 * reached behind an editor, which is a modal sheet over an inert page, but
 * Back still changes the address, and that is not asked about.
 */
export function useUnsavedGuard(dirty: boolean): void {
  useEffect(() => {
    if (!dirty) return
    const release = trackEdits()
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      // The spelling older browsers still need before they show the prompt.
      event.returnValue = ''
    }
    window.addEventListener('beforeunload', warn)
    return () => { release(); window.removeEventListener('beforeunload', warn) }
  }, [dirty])
}

/** The phases of a check-then-write form in which it holds edits not yet written. */
export const DIRTY_PHASES: readonly string[] = ['editing', 'findings', 'confirm', 'refused']
