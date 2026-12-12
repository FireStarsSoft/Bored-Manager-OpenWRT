import { cn } from '../lib/utils'

/**
 * The four tones a status can take (the UI contract) - the
 * same four the contract's labels carry in their `class` (`ok`, `busy`,
 * `bad`, `idle`), so a label and its colour come from one place.
 */
export type Tone = 'ok' | 'busy' | 'bad' | 'idle'

export const TONES: readonly Tone[] = ['ok', 'busy', 'bad', 'idle']

/** A label `class` from `enums.json` as a tone; anything else is `idle`. */
export function toneOf(value: unknown): Tone {
  if (value === 'warn') return 'busy'
  return (TONES as readonly unknown[]).includes(value) ? (value as Tone) : 'idle'
}

/** The fill a dot takes: the app's status fills, fine at dot size (§3.2). */
export const DOT: Record<Tone, string> = {
  ok: 'bg-success',
  busy: 'bg-warning',
  bad: 'bg-destructive',
  idle: 'bg-muted-foreground'
}

/** The colour a status WORD takes on the page: the `*-text` tokens, 4.5:1 in both themes. */
export const TEXT: Record<Tone, string> = {
  ok: 'text-ok-text',
  busy: 'text-warn-text',
  bad: 'text-bad-text',
  idle: 'text-muted-foreground'
}

/**
 * A dot and the word beside it. Never the dot alone: colour is never the only
 * cue (the UI contract), so the word is always there, and the dot is hidden
 * from assistive technology because the word already says it.
 */
export function StatusDot({ tone, children, className }: { tone: Tone; children: React.ReactNode; className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1.5', TEXT[tone], className)}>
      <span aria-hidden="true" className={cn('size-2 shrink-0 rounded-full', DOT[tone])} />
      <span>{children}</span>
    </span>
  )
}
