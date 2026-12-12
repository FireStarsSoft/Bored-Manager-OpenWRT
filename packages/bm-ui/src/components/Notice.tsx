import { CircleAlert, Info, TriangleAlert } from 'lucide-react'

import { cn } from '../lib/utils'

export type NoticeTone = 'info' | 'warn' | 'bad'

const LOOK: Record<NoticeTone, { box: string; text: string; Icon: typeof Info }> = {
  info: { box: 'border-border bg-muted', text: 'text-foreground', Icon: Info },
  warn: { box: 'border-warning/40 bg-warning/10', text: 'text-warn-text', Icon: TriangleAlert },
  bad: { box: 'border-destructive/40 bg-destructive/10', text: 'text-bad-text', Icon: CircleAlert }
}

/**
 * A sentence that belongs next to the thing it is about (the UI contract): a
 * refusal under the control that was refused, a `read:false` above the table
 * that was not read. Inline, never a toast. `live` makes it an `aria-live`
 * region for a sentence that arrives after the page drew - the default, since
 * nearly every notice here reports something the router just answered.
 */
export function Notice({
  tone = 'info',
  title,
  children,
  action,
  live = true,
  className
}: {
  tone?: NoticeTone
  title?: React.ReactNode
  children?: React.ReactNode
  action?: React.ReactNode
  live?: boolean
  className?: string
}) {
  const look = LOOK[tone]
  return (
    <div
      role={live ? 'status' : undefined}
      aria-live={live ? 'polite' : undefined}
      data-tone={tone}
      className={cn('flex items-start gap-2 rounded-md border px-3 py-2 text-sm', look.box, className)}
    >
      <look.Icon aria-hidden="true" className={cn('mt-0.5 size-4 shrink-0', look.text)} />
      <div className="min-w-0 flex-1">
        {title && <p className={cn('font-medium', look.text)}>{title}</p>}
        {children && <div className={cn(title ? 'text-foreground' : look.text, 'break-words')}>{children}</div>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  )
}
