import { create } from 'zustand'

import type { Asked } from '../api/run'

/**
 * Work the router does after the call that started it has returned - an
 * install, an update - watched by polling (the UI contract `JobPanel`; design
 * §6b: an install outlives the 20 s transport timeout by minutes, so no page
 * ever waits on one reply for it).
 *
 * The polling lives here, outside React, keyed by the job's id: the panel
 * outlives the button that started it, and outlives the page too - leave
 * Maintenance for the Overview and the job is still being asked about, and
 * still on screen, in the shell's dock. A running job is asked every two
 * seconds whether the tab is on screen or not: somebody who started an
 * update and looked away wants the answer when they come back, and a job is
 * one explicit act, not a page left open.
 *
 * A check that gets no answer keeps the last one and says so; the job is
 * asked again, because a router installing packages is exactly a router that
 * may stop answering for a while (an update restarts the daemons).
 */

export type JobState = 'queued' | 'running' | 'done' | 'failed' | 'cancelled'

export const TERMINAL: ReadonlySet<JobState> = new Set<JobState>(['done', 'failed', 'cancelled'])

export const JOB_POLL_MS = 2000

/** One reading of a job, whatever verb it came from - each page adapts its own reply to this. */
export type JobSnapshot = {
  state: JobState
  /** The router's own words for the step it is on. */
  step?: string | null
  /** Free space where the packages go, in KB. */
  freeKb?: number | null
  /** The exit status of a step that failed. */
  exit?: number | null
  /** What the failed step printed. */
  output?: string | null
  /** The router's sentence for a failure or a cancellation. */
  reason?: string | null
}

export type JobReader = () => Promise<Asked<JobSnapshot>>

export type Job = {
  id: string
  title: string
  snapshot: JobSnapshot | null
  /** The last check's failure, or null when it answered. */
  error: string | null
  startedAt: number
  checkedAt: number
}

export const useJobs = create<{ jobs: Job[] }>(() => ({ jobs: [] }))

const readers = new Map<string, JobReader>()
const timers = new Map<string, ReturnType<typeof setTimeout>>()
const settled = new Map<string, (snapshot: JobSnapshot) => void>()

function patch(id: string, change: Partial<Job>): void {
  useJobs.setState((state) => ({ jobs: state.jobs.map((job) => (job.id === id ? { ...job, ...change } : job)) }))
}

function stop(id: string): void {
  const timer = timers.get(id)
  if (timer !== undefined) clearTimeout(timer)
  timers.delete(id)
}

async function check(id: string): Promise<void> {
  timers.delete(id)
  const read = readers.get(id)
  if (!read) return
  const answer = await read()
  if (readers.get(id) !== read) return
  if (answer.ok) patch(id, { snapshot: answer.data, error: null, checkedAt: Date.now() })
  else patch(id, { error: answer.error, checkedAt: Date.now() })
  if (answer.ok && TERMINAL.has(answer.data.state)) {
    readers.delete(id)
    const done = settled.get(id)
    settled.delete(id)
    done?.(answer.data)
    return
  }
  timers.set(
    id,
    setTimeout(() => void check(id), JOB_POLL_MS)
  )
}

/**
 * Starts watching job `id`: asked at once, then every two seconds until it
 * is done, failed or cancelled - and then `onSettled` once, with the last
 * reading, so the card that started it can ask its own question again.
 */
export function startJob(id: string, title: string, read: JobReader, onSettled?: (snapshot: JobSnapshot) => void): void {
  stop(id)
  readers.set(id, read)
  if (onSettled) settled.set(id, onSettled)
  else settled.delete(id)
  const now = Date.now()
  useJobs.setState((state) => ({
    jobs: [...state.jobs.filter((job) => job.id !== id), { id, title, snapshot: null, error: null, startedAt: now, checkedAt: 0 }]
  }))
  void check(id)
}

/** Stops watching `id` and takes its panel away. */
export function dismissJob(id: string): void {
  stop(id)
  readers.delete(id)
  settled.delete(id)
  useJobs.setState((state) => ({ jobs: state.jobs.filter((job) => job.id !== id) }))
}

/** Whether job `id` is on screen and not finished - the control that starts it stays disabled meanwhile. */
export function isRunning(job: Job | null): boolean {
  return !!job && !TERMINAL.has(job.snapshot?.state ?? 'queued')
}

export function useJob(id: string): Job | null {
  return useJobs((state) => state.jobs.find((job) => job.id === id) ?? null)
}
