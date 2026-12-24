import { useEffect, useRef } from 'react'

import { cn } from '../lib/utils'

/**
 * Set by the shell when the address changes after the first page drew; the
 * next page heading to mount takes focus and clears it. A module flag rather
 * than an effect in the shell, because pages are lazy chunks: the shell's
 * effect runs before the page's heading exists.
 */
let focusNext = false

export function focusNextTitle(): void {
  focusNext = true
}

/**
 * A page's heading (the UI contract): the page's name, the tab's title, and -
 * after a move from another page - where keyboard focus lands, so a keyboard
 * or screen-reader user starts on the page they asked for rather than on the
 * link they pressed. The first page of a visit takes no focus: the skip link
 * is the first stop there.
 */
export function PageTitle({ children, sentence, actions, className }: { children: string; sentence?: React.ReactNode; actions?: React.ReactNode; className?: string }) {
  const heading = useRef<HTMLHeadingElement>(null)

  useEffect(() => {
    document.title = `${children} · Bored Manager`
    if (focusNext) {
      focusNext = false
      heading.current?.focus({ preventScroll: true })
    }
  }, [children])

  return (
    <header className={cn('flex flex-wrap items-end justify-between gap-x-4 gap-y-2', className)}>
      <div className="flex min-w-0 flex-col gap-1">
        <h1 ref={heading} tabIndex={-1} className="rounded-sm text-xl font-semibold text-balance focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none">
          {children}
        </h1>
        {sentence && <p className="max-w-prose text-sm text-muted-foreground">{sentence}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  )
}
