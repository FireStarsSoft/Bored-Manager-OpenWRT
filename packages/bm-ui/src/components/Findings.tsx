import { label } from '../i18n/vocab.gen'
import { cn } from '../lib/utils'
import { StatusDot, type Tone } from './Status'

/** One line of a `*_check` reply's `findings[]` (`bm.model.findings.finding(level, label, detail)`). */
export type Finding = { level?: unknown; label?: unknown; detail?: unknown }

/**
 * The design system's reading of `findingLevel` (the UI contract, `Findings`:
 * ok · warn · bad · unknown). Kept here, beside the one component that
 * draws it, rather than read off `enums.json`'s historical LuCI class.
 */
const LEVEL_TONE: Readonly<Record<string, Tone>> = { pass: 'ok', info: 'idle', warning: 'busy', error: 'bad' }

export function findingTone(level: unknown): Tone {
  return (typeof level === 'string' && LEVEL_TONE[level]) || 'idle'
}

/**
 * What a check said about a spec, one finding per line - the level as a dot
 * and a word, the router's own sentence, and its detail under it - in the
 * daemon's order. A list, next to the form it is about; never a toast
 * (the UI contract). Empty text is skipped rather than drawn as a bare dot.
 */
export function Findings({ findings, className }: { findings: readonly Finding[]; className?: string }) {
  const shown = findings.filter((one) => one && (String(one.label ?? '').trim() || String(one.detail ?? '').trim()))
  if (!shown.length) return null
  return (
    <ul className={cn('flex flex-col gap-2 text-sm', className)}>
      {shown.map((one, i) => {
        const level = typeof one.level === 'string' ? one.level : ''
        return (
          <li key={i} data-level={level || 'unknown'} className="flex flex-col gap-0.5">
            <span className="flex flex-wrap items-baseline gap-x-2">
              <StatusDot tone={findingTone(level)} className="shrink-0 font-medium">
                {level ? label('findingLevel', level) : '?'}
              </StatusDot>
              <span className="break-words text-foreground">{String(one.label ?? '')}</span>
            </span>
            {String(one.detail ?? '').trim() && <span className="pl-3.5 break-words text-muted-foreground">{String(one.detail)}</span>}
          </li>
        )
      })}
    </ul>
  )
}
