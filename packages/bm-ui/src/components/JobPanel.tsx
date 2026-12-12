import { X } from 'lucide-react'

import { dismissJob, TERMINAL, useJobs, type Job, type JobState } from '../app/jobs'
import { t } from '../i18n/t'
import { formatBytes, formatDuration } from '../lib/format'
import { cn } from '../lib/utils'
import { StatusDot, type Tone } from './Status'
import { Button } from './ui/button'

const STATE_TONE: Record<JobState, Tone> = { queued: 'idle', running: 'busy', done: 'ok', failed: 'bad', cancelled: 'idle' }

function stateWord(state: JobState): string {
  switch (state) {
    case 'queued':
      return t('queued')
    case 'running':
      return t('running')
    case 'done':
      return t('done')
    case 'failed':
      return t('failed')
    case 'cancelled':
      return t('cancelled')
  }
}

/**
 * One job, as it stands (the UI contract `JobPanel`: queued · running (step,
 * free KB) · done · failed (exit, output) · cancelled). The step and the
 * failure are the router's own words; what it printed is there to read, not
 * summarised away.
 */
export function JobPanel({ job, now = Date.now(), className }: { job: Job; now?: number; className?: string }) {
  const snap = job.snapshot
  const state: JobState = snap?.state ?? 'queued'
  const finished = TERMINAL.has(state)
  return (
    <section aria-label={job.title} data-state={state} className={cn('flex flex-col gap-1.5 rounded-lg border bg-card p-3 text-card-foreground shadow-md', className)}>
      <header className="flex items-start justify-between gap-2">
        <h3 className="min-w-0 truncate text-sm font-semibold" title={job.title}>
          {job.title}
        </h3>
        {finished && (
          <Button type="button" variant="ghost" size="icon-sm" aria-label={t('Dismiss %s', job.title)} onClick={() => dismissJob(job.id)}>
            <X aria-hidden="true" />
          </Button>
        )}
      </header>
      <p className="flex flex-wrap items-center gap-x-3 text-sm" aria-live="polite">
        <StatusDot tone={STATE_TONE[state]}>{stateWord(state)}</StatusDot>
        {snap?.step && <span className="break-words text-muted-foreground">{snap.step}</span>}
      </p>
      {typeof snap?.freeKb === 'number' && (
        <p className="text-xs text-muted-foreground">{t('%s free on the router', formatBytes(snap.freeKb * 1024))}</p>
      )}
      {snap?.reason && <p className={cn('text-sm', state === 'failed' ? 'text-bad-text' : 'text-foreground')}>{snap.reason}</p>}
      {state === 'failed' && typeof snap?.exit === 'number' && <p className="text-xs text-muted-foreground">{t('Exit status %d', snap.exit)}</p>}
      {state === 'failed' && snap?.output && (
        <details className="text-xs">
          <summary className="cursor-pointer text-muted-foreground">{t('What it printed')}</summary>
          <pre className="mt-1 max-h-48 overflow-auto rounded-md bg-muted p-2 font-mono whitespace-pre-wrap break-words">{snap.output}</pre>
        </details>
      )}
      {job.error && !finished && <p className="text-xs text-warn-text">{t('The last check did not get an answer: %s', job.error)}</p>}
      <p className="text-xs text-muted-foreground tabular-nums">{t('Started %s ago', formatDuration((now - job.startedAt) / 1000))}</p>
    </section>
  )
}

/** Every job still on screen, stacked where the page's own controls are not (the shell mounts it once). */
export function JobDock() {
  const jobs = useJobs((state) => state.jobs)
  if (!jobs.length) return null
  return (
    <div aria-label={t('Jobs')} role="region" className="fixed right-2 bottom-20 z-40 flex w-[min(24rem,calc(100%-1rem))] flex-col gap-2 min-[769px]:right-4 min-[769px]:bottom-4">
      {jobs.map((job) => (
        <JobPanel key={job.id} job={job} />
      ))}
    </div>
  )
}
